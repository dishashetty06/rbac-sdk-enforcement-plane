"""Thread-safe in-memory policy store (copy-on-write).

Design rationale — this is the hot path for ``check_access`` and must resolve
in microseconds under heavy concurrency:

* **Reads are lock-free.** A read grabs the current map *reference* (a single
  attribute load, which is atomic under the CPython GIL) and does one ``dict``
  + ``frozenset`` membership test — both O(1). No lock is taken, so reader
  threads never contend with each other or block on a writer.
* **Writes copy-then-swap under a lock.** A mutation takes ``self._lock``,
  builds a *new* dict from the current one, applies the change, then atomically
  rebinds ``self._data``. In-flight readers keep using the old map until they
  re-read the reference; they never observe a half-mutated dict.

This is the standard read-mostly pattern and satisfies the "execute atomically
against the internal cache" requirement without paying lock cost on every
authorization check. Capability sets are ``frozenset`` so they can't be mutated
in place by accident.
"""
from __future__ import annotations

import threading
from typing import Iterable, Mapping

from .types import RoleCapabilityMap


class PolicyStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: RoleCapabilityMap = {}
        self._hydrated = False

    # -- reads (lock-free hot path) -------------------------------------- #
    def has_capability(self, role_id: str, action: str) -> bool:
        data = self._data  # atomic reference read
        caps = data.get(role_id)
        return caps is not None and action in caps

    def current(self) -> RoleCapabilityMap:
        """Return the current immutable map reference (for diagnostics)."""
        return self._data

    @property
    def hydrated(self) -> bool:
        return self._hydrated

    def role_count(self) -> int:
        return len(self._data)

    def snapshot(self) -> dict[str, set[str]]:
        data = self._data
        return {role: set(caps) for role, caps in data.items()}

    # -- writes (serialized, copy-on-write) ------------------------------ #
    def replace_all(self, mapping: Mapping[str, Iterable[str]]) -> None:
        """Atomically replace the entire policy map (used at bootstrap)."""
        new_data: RoleCapabilityMap = {
            role: frozenset(caps) for role, caps in mapping.items()
        }
        with self._lock:
            self._data = new_data
            self._hydrated = True

    def upsert_role(self, role_id: str, capabilities: Iterable[str]) -> None:
        caps = frozenset(capabilities)
        with self._lock:
            new_data = dict(self._data)
            new_data[role_id] = caps
            self._data = new_data

    def remove_role(self, role_id: str) -> bool:
        with self._lock:
            if role_id not in self._data:
                return False
            new_data = dict(self._data)
            del new_data[role_id]
            self._data = new_data
            return True
