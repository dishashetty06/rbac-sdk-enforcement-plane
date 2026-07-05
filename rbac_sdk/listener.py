"""Module 3 + 4: Background Pub/Sub sync listener and resilience.

A daemon thread maintains a streaming pull against a per-instance, server-side
*filtered* subscription on ``rbac-policy-updates``. Each delivered message is a
policy mutation; the callback patches the in-memory :class:`PolicyStore`.

Resilience properties:
* The subscription filter ``attributes.tenant_id = "<id>"`` guarantees this
  instance only ever receives its own tenant's mutations (defense-in-depth is
  also applied in the callback).
* Connection drops trigger exponential backoff with random jitter; the thread
  reconnects without involving the host application.
* While disconnected the store is untouched, so ``check_access`` keeps serving
  the last validated state ("graceful stale mode"). Warnings go to stderr.

``google-cloud-pubsub`` is imported lazily inside the methods that need it so
the package imports cheaply and the listener is fully mockable in tests.
"""
from __future__ import annotations

import json
import logging
import random
import threading
import uuid
from typing import Optional

from .store import PolicyStore
from .types import EventType, PubSubMessage

logger = logging.getLogger("rbac_sdk.listener")


class PubSubSyncListener:
    def __init__(
        self,
        *,
        store: PolicyStore,
        gcp_project_id: str,
        topic_id: str,
        tenant_id: str,
        subscription_id: Optional[str] = None,
        ack_deadline_seconds: int = 30,
        subscription_ttl_seconds: int = 86_400,
        backoff_base: float = 1.0,
        backoff_max: float = 60.0,
        backoff_jitter: float = 1.0,
    ) -> None:
        self._store = store
        self._project_id = gcp_project_id
        self._topic_id = topic_id
        self._tenant_id = tenant_id
        # Each SDK instance needs its *own* subscription so every instance gets
        # every mutation (a shared subscription would load-balance them).
        self._subscription_id = subscription_id or f"rbac-sdk-{tenant_id}-{uuid.uuid4().hex[:12]}"
        self._ack_deadline_seconds = ack_deadline_seconds
        self._subscription_ttl_seconds = subscription_ttl_seconds

        self._backoff_base = backoff_base
        self._backoff_max = backoff_max
        self._backoff_jitter = backoff_jitter

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state_lock = threading.Lock()
        self._connected = False
        self._subscriber = None  # google SubscriberClient (lazy)
        self._streaming_future = None

    # -- public lifecycle ------------------------------------------------ #
    @property
    def connected(self) -> bool:
        with self._state_lock:
            return self._connected

    @property
    def subscription_path(self) -> str:
        return f"projects/{self._project_id}/subscriptions/{self._subscription_id}"

    @property
    def topic_path(self) -> str:
        return f"projects/{self._project_id}/topics/{self._topic_id}"

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="rbac-pubsub-sync", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        future = self._streaming_future
        if future is not None:
            try:
                future.cancel()
            except Exception:  # noqa: BLE001
                pass
        if self._thread:
            self._thread.join(timeout=timeout)
        self._cleanup_subscription()

    # -- subscriber wiring (lazy import; patched in tests) --------------- #
    def _build_subscriber(self):
        from google.cloud import pubsub_v1  # local import keeps package light

        return pubsub_v1.SubscriberClient()

    def _ensure_subscription(self) -> None:
        """Create the filtered subscription if it does not already exist."""
        from google.api_core.exceptions import AlreadyExists

        assert self._subscriber is not None
        filter_expr = f'attributes.tenant_id = "{self._tenant_id}"'
        try:
            self._subscriber.create_subscription(
                request={
                    "name": self.subscription_path,
                    "topic": self.topic_path,
                    "filter": filter_expr,
                    "ack_deadline_seconds": self._ack_deadline_seconds,
                    # If this instance dies, GCP reclaims the subscription.
                    "expiration_policy": {
                        "ttl": {"seconds": self._subscription_ttl_seconds}
                    },
                }
            )
            logger.info("Created filtered subscription %s", self.subscription_path)
        except AlreadyExists:
            logger.debug("Subscription %s already exists; reusing", self.subscription_path)

    def _start_streaming_pull(self):
        return self._subscriber.subscribe(
            self.subscription_path, callback=self._on_message
        )

    # -- background loop with backoff ------------------------------------ #
    def _compute_backoff(self, attempt: int) -> float:
        """Exponential backoff capped at ``backoff_max`` plus random jitter."""
        delay = min(self._backoff_base * (2 ** attempt), self._backoff_max)
        return delay + random.uniform(0.0, self._backoff_jitter)

    def _run(self) -> None:
        attempt = 0
        while not self._stop.is_set():
            try:
                if self._subscriber is None:
                    self._subscriber = self._build_subscriber()
                self._ensure_subscription()
                future = self._start_streaming_pull()
                self._streaming_future = future
                with self._state_lock:
                    self._connected = True
                attempt = 0  # reset backoff after a clean (re)connect
                logger.info("RBAC sync listener streaming from %s", self.subscription_path)

                # Block until the stream errors or stop() is requested. Poll so
                # shutdown stays responsive.
                while not self._stop.is_set():
                    try:
                        future.result(timeout=1.0)
                        break  # future resolved cleanly -> exit inner loop
                    except TimeoutError:
                        continue  # still streaming
                if self._stop.is_set():
                    future.cancel()
                    break
            except Exception as exc:  # noqa: BLE001 - resilience boundary
                with self._state_lock:
                    self._connected = False
                delay = self._compute_backoff(attempt)
                # Structured, loud, but non-fatal: we keep serving stale state.
                logger.warning(
                    "RBAC Pub/Sub sync disconnected; serving last-known policy "
                    "state (STALE MODE). attempt=%d retry_in=%.2fs error=%r",
                    attempt,
                    delay,
                    exc,
                )
                attempt += 1
                # Interruptible sleep so stop() doesn't wait out the backoff.
                self._stop.wait(delay)

        with self._state_lock:
            self._connected = False

    # -- delta patch handler --------------------------------------------- #
    def _on_message(self, message: PubSubMessage) -> None:
        """Apply a single policy mutation to the local cache.

        Fail-closed for the *cache*: on any parsing/validation problem we never
        mutate the store, and we ack genuinely irrelevant messages while
        nacking ones we couldn't process (so they redeliver).
        """
        try:
            attributes = dict(getattr(message, "attributes", {}) or {})
            # Defense in depth: the subscription filter should already guarantee
            # this, but drop anything not addressed to our tenant.
            msg_tenant = attributes.get("tenant_id")
            if msg_tenant is not None and msg_tenant != self._tenant_id:
                logger.warning(
                    "Discarding cross-tenant message (got %s, expected %s)",
                    msg_tenant,
                    self._tenant_id,
                )
                message.ack()
                return

            payload = json.loads(message.data.decode("utf-8"))
            event_type = payload.get("event_type")
            data = payload.get("data") or {}
            role_id = data.get("role_id")

            if event_type in EventType.ROLE_UPSERT_EVENTS:
                if not role_id:
                    message.ack()  # malformed but unprocessable -> don't requeue
                    return
                capabilities = data.get("capabilities") or []
                self._store.upsert_role(role_id, capabilities)
                logger.info("Cache patched: upsert role=%s caps=%d", role_id, len(capabilities))

            elif event_type in EventType.ROLE_DELETE_EVENTS:
                if role_id:
                    self._store.remove_role(role_id)
                    logger.info("Cache patched: removed role=%s", role_id)

            # Other event types (GRANT_*, CAPABILITY_*) do not affect the local
            # role->capability map; acknowledge and ignore.

            message.ack()
        except Exception as exc:  # noqa: BLE001
            # Could not safely apply -> leave cache untouched and let Pub/Sub
            # redeliver. Never raise into the streaming pull thread.
            logger.error("Failed to apply policy message: %r", exc)
            try:
                message.nack()
            except Exception:  # noqa: BLE001
                pass

    # -- cleanup --------------------------------------------------------- #
    def _cleanup_subscription(self) -> None:
        if self._subscriber is None:
            return
        try:
            self._subscriber.delete_subscription(
                request={"subscription": self.subscription_path}
            )
            logger.info("Deleted subscription %s", self.subscription_path)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Subscription cleanup skipped: %r", exc)
        finally:
            try:
                self._subscriber.close()
            except Exception:  # noqa: BLE001
                pass
            self._subscriber = None
