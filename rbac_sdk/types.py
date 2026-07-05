"""Shared type definitions and protocol-level constants.

These mirror the contract emitted by the Management Plane so the two halves of
the platform stay wire-compatible:

  * Pub/Sub topic .......... ``rbac-policy-updates``
  * Message attributes ..... ``tenant_id``, ``event_type``  (server-side filter)
  * Message body (JSON) ..... event_id, tenant_id, event_type, timestamp, data
  * Role event ``data`` ..... {role_id, action, capabilities[]}
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable

# role_id -> immutable set of "resource:action" capability strings.
RoleCapabilityMap = dict[str, frozenset[str]]


class EventType:
    """Event types published by the Management Plane (string constants)."""

    ROLE_CREATED = "ROLE_CREATED"
    ROLE_UPDATED = "ROLE_UPDATED"
    ROLE_DELETED = "ROLE_DELETED"
    GRANT_CREATED = "GRANT_CREATED"
    GRANT_REVOKED = "GRANT_REVOKED"
    CAPABILITY_CREATED = "CAPABILITY_CREATED"
    CAPABILITY_DELETED = "CAPABILITY_DELETED"

    # Events that mutate the local role->capability map this SDK maintains.
    ROLE_UPSERT_EVENTS = frozenset({ROLE_CREATED, ROLE_UPDATED})
    ROLE_DELETE_EVENTS = frozenset({ROLE_DELETED})


class FallbackPolicy:
    DENY = "DENY"
    ALLOW = "ALLOW"
    VALID = frozenset({DENY, ALLOW})


@runtime_checkable
class PubSubMessage(Protocol):
    """Structural type for a google-cloud-pubsub received message.

    Declared as a Protocol so the callback can be unit-tested with a lightweight
    fake instead of importing the gRPC client.
    """

    data: bytes

    @property
    def attributes(self) -> dict[str, str]: ...

    def ack(self) -> None: ...

    def nack(self) -> None: ...
