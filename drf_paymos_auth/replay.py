"""Pluggable replay protection stores with ownership tokens for Paymos DRF webhooks.

Guarantees:
- Thread-safe bounded TTL + capacity storage (:class:`InMemoryPaymosReplayStore`).
- Strict insertion order so replaying an older ``event_id`` never refreshes its
  eviction position or evicts newer unexpired events.
- Ownership tokens (:meth:`try_acquire_lease` / :meth:`release(event_id, owner_token)`)
  so a delayed rollback from an earlier request can never delete a newer request's lease.
- Optional Django cache backend (:class:`DjangoCachePaymosReplayStore`) using atomic
  ``cache.add()`` with SHA-256 cache-key normalization and ownership-token verification
  before ``cache.delete()`` on rollback.
- Fail-closed validation rejecting empty, whitespace-only, or control-bearing ``event_id``
  values, and rejecting non-finite custom clock readings.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any, Protocol, runtime_checkable

from django.core.cache import caches

from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    contains_whitespace_or_control,
)

__all__ = (
    "DEFAULT_REPLAY_MAX_ENTRIES",
    "DEFAULT_REPLAY_TTL_SECONDS",
    "MAX_EVENT_ID_LENGTH",
    "DjangoCachePaymosReplayStore",
    "InMemoryPaymosReplayStore",
    "NoopPaymosReplayStore",
    "PaymosReplayStore",
)

DEFAULT_REPLAY_MAX_ENTRIES = 10_000
DEFAULT_REPLAY_TTL_SECONDS = 86_400.0
MAX_EVENT_ID_LENGTH = 256

_REDIS_CAS_DELETE_LUA = (
    'if redis.call("GET", KEYS[1]) == ARGV[1] then '
    'return redis.call("DEL", KEYS[1]) '
    'else return 0 end'
)


def _validate_event_id(event_id: str) -> str:
    if (
        not isinstance(event_id, str)
        or not event_id
        or event_id != event_id.strip()
        or len(event_id) > MAX_EVENT_ID_LENGTH
        or contains_control_char(event_id)
        or contains_lone_surrogate(event_id)
    ):
        raise ValueError(
            "event_id must be a 1..256-char string without leading/trailing whitespace, controls, or lone surrogates."
        )
    return event_id


def _is_valid_event_id_format(event_id: Any) -> bool:
    return (
        isinstance(event_id, str)
        and bool(event_id)
        and event_id == event_id.strip()
        and len(event_id) <= MAX_EVENT_ID_LENGTH
        and not contains_control_char(event_id)
        and not contains_lone_surrogate(event_id)
    )


def _validate_positive_ttl(ttl_seconds: Any) -> float:
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, (int, float))
        or not math.isfinite(ttl_seconds)
        or ttl_seconds <= 0
    ):
        raise ValueError("ttl_seconds must be a positive finite number.")
    return float(ttl_seconds)


@runtime_checkable
class PaymosReplayStore(Protocol):
    """Protocol for webhook ``event_id`` replay protection with ownership-token leases."""

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Atomically claim ``event_id`` if unseen/expired.

        Returns a unique non-empty ``owner_token`` when newly acquired, or ``None`` if
        ``event_id`` is already active. Must raise ``ValueError`` on empty/blank ``event_id``.
        """
        ...

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        """Release ``event_id`` on downstream exception or HTTP ``>= 500``.

        When ``owner_token`` is supplied, only releases the entry if the stored token matches.
        """
        ...

    def has_seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently active and unexpired."""
        ...


class InMemoryPaymosReplayStore:
    """Thread-safe bounded TTL + capacity replay store with per-lease ownership tokens."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        validated_ttl = _validate_positive_ttl(ttl_seconds)
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        self._max_entries = max_entries
        self._ttl_seconds = validated_ttl
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        # Maps event_id -> (expires_at_monotonic, owner_token)
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._has_custom_ttl = False
        self._seq = 0
        self._lock = threading.Lock()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _read_clock(self) -> float:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise RuntimeError("Replay store clock returned a non-finite timestamp.")
        return float(now)

    def _evict_expired_locked(self, now: float) -> None:
        if not self._entries:
            return
        if not self._has_custom_ttl:
            while self._entries:
                oldest_key, (oldest_exp, _) = next(iter(self._entries.items()))
                if oldest_exp <= now:
                    self._entries.pop(oldest_key, None)
                else:
                    break
            return
        expired = [key for key, (expires_at, _) in self._entries.items() if expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Atomically acquire an ownership-token lease for ``event_id``, or return ``None`` on replay."""
        clean_id = _validate_event_id(event_id)
        effective_ttl = (
            _validate_positive_ttl(ttl_seconds) if ttl_seconds is not None else self._ttl_seconds
        )

        with self._lock:
            now = self._read_clock()
            if effective_ttl != self._ttl_seconds:
                self._has_custom_ttl = True
            self._evict_expired_locked(now)
            existing = self._entries.get(clean_id)
            if existing is not None and existing[0] > now:
                # Never refresh insertion order on replay so old replays cannot evict fresh events.
                return None
            if clean_id in self._entries:
                self._entries.pop(clean_id, None)
            self._seq += 1
            owner_token = f"{self._seq:x}:{secrets.token_hex(12)}"
            self._entries[clean_id] = (now + effective_ttl, owner_token)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return owner_token

    def try_acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        """Convenience wrapper returning ``True`` iff ``event_id`` was newly acquired."""
        return self.try_acquire_lease(event_id, ttl_seconds=ttl_seconds) is not None

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        """Release ``event_id`` (guarded by ``owner_token`` when provided)."""
        if not _is_valid_event_id_format(event_id):
            return
        with self._lock:
            if owner_token is None:
                self._entries.pop(event_id, None)
                return
            if not isinstance(owner_token, str) or not owner_token:
                return
            existing = self._entries.get(event_id)
            if existing is not None and hmac.compare_digest(existing[1], owner_token):
                self._entries.pop(event_id, None)

    def has_seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently active and unexpired."""
        if not _is_valid_event_id_format(event_id):
            return False
        with self._lock:
            now = self._read_clock()
            self._evict_expired_locked(now)
            existing = self._entries.get(event_id)
            return existing is not None and existing[0] > now

    def __len__(self) -> int:
        with self._lock:
            self._evict_expired_locked(self._read_clock())
            return len(self._entries)


class DjangoCachePaymosReplayStore:
    """Django cache-backed replay store using atomic ``cache.add()`` with ownership-token rollback.

    Compatible with ``LocMemCache``, ``RedisCache``, ``PyMemcacheCache``, and custom Django
    cache backends. Event IDs are SHA-256 hashed into fixed-length ASCII cache keys so
    Memcached/Redis key constraints are always respected.
    """

    def __init__(
        self,
        *,
        cache_alias: str = "default",
        cache: Any | None = None,
        key_prefix: str = "paymos:webhook:evt:",
        ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
    ) -> None:
        if (
            not isinstance(cache_alias, str)
            or not cache_alias
            or contains_whitespace_or_control(cache_alias)
            or contains_lone_surrogate(cache_alias)
        ):
            raise ValueError("cache_alias must be a non-empty string without whitespace or controls.")
        if (
            not isinstance(key_prefix, str)
            or not key_prefix
            or not key_prefix.isascii()
            or len(key_prefix) > 64
            or contains_whitespace_or_control(key_prefix)
            or contains_lone_surrogate(key_prefix)
        ):
            raise ValueError(
                "key_prefix must be a 1..64-char ASCII string without whitespace or controls."
            )
        self._cache_alias = cache_alias
        self._explicit_cache = cache
        self._key_prefix = key_prefix
        self._ttl_seconds = _validate_positive_ttl(ttl_seconds)
        self._lock = threading.Lock()

    @property
    def cache_alias(self) -> str:
        return self._cache_alias

    @property
    def key_prefix(self) -> str:
        return self._key_prefix

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _get_backend(self) -> Any:
        if self._explicit_cache is not None:
            return self._explicit_cache
        return caches[self._cache_alias]

    def _make_cache_key(self, event_id: str) -> str:
        digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()
        return f"{self._key_prefix}{digest}"

    def _compute_cache_timeout(self, backend: Any, effective_ttl: float) -> int | float:
        if effective_ttl < 1.0 and type(backend).__name__ == "LocMemCache":
            return effective_ttl
        return max(1, int(math.ceil(effective_ttl)))

    def _format_backend_key(self, backend: Any, cache_key: str) -> str:
        make_and_validate = getattr(backend, "make_and_validate_key", None)
        if callable(make_and_validate):
            return str(make_and_validate(cache_key))
        make_key = getattr(backend, "make_key", None)
        if callable(make_key):
            return str(make_key(cache_key))
        return cache_key

    def _try_atomic_redis_cas_delete(
        self,
        backend: Any,
        cache_key: str,
        owner_token: str,
    ) -> bool:
        """Execute server-side atomic Lua compare-and-delete when backed by a Redis client."""
        # 1. Django's built-in django.core.cache.backends.redis.RedisCache
        inner_cache = getattr(backend, "_cache", None)
        if inner_cache is not None:
            get_client = getattr(inner_cache, "get_client", None)
            serializer = getattr(inner_cache, "_serializer", None)
            dumps_fn = getattr(serializer, "dumps", None) if serializer is not None else None
            if callable(get_client) and callable(dumps_fn):
                try:
                    full_key = self._format_backend_key(backend, cache_key)
                    client = get_client(full_key, write=True)
                    eval_fn = getattr(client, "eval", None)
                    if callable(eval_fn):
                        serialized_val = dumps_fn(owner_token)
                        eval_fn(_REDIS_CAS_DELETE_LUA, 1, full_key, serialized_val)
                        return True
                except Exception:
                    return False

        # 2. django-redis (django_redis.cache.RedisCache) — skip HerdClient (which packs values)
        dj_client = getattr(backend, "client", None)
        if dj_client is not None and not callable(getattr(dj_client, "_pack", None)):
            get_client = getattr(dj_client, "get_client", None)
            encode_fn = getattr(dj_client, "encode", None)
            if callable(get_client) and callable(encode_fn):
                try:
                    full_key = self._format_backend_key(backend, cache_key)
                    client = get_client(write=True)
                    eval_fn = getattr(client, "eval", None)
                    if callable(eval_fn):
                        encoded_val = encode_fn(owner_token)
                        eval_fn(_REDIS_CAS_DELETE_LUA, 1, full_key, encoded_val)
                        return True
                except Exception:
                    return False

        return False

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Atomically claim ``event_id`` via ``cache.add()``, returning a unique ``owner_token``."""
        clean_id = _validate_event_id(event_id)
        effective_ttl = (
            _validate_positive_ttl(ttl_seconds) if ttl_seconds is not None else self._ttl_seconds
        )
        cache_key = self._make_cache_key(clean_id)
        owner_token = f"dj:{secrets.token_hex(16)}"
        backend = self._get_backend()
        cache_timeout = self._compute_cache_timeout(backend, effective_ttl)
        with self._lock:
            acquired = bool(backend.add(cache_key, owner_token, timeout=cache_timeout))
        return owner_token if acquired else None

    def try_acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        """Convenience wrapper returning ``True`` iff ``event_id`` was newly acquired."""
        return self.try_acquire_lease(event_id, ttl_seconds=ttl_seconds) is not None

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        """Release ``event_id`` from Django cache after verifying ``owner_token`` when supplied."""
        if not _is_valid_event_id_format(event_id):
            return
        cache_key = self._make_cache_key(event_id)
        backend = self._get_backend()
        if owner_token is None:
            with self._lock:
                backend.delete(cache_key)
            return
        if not isinstance(owner_token, str) or not owner_token:
            return
        with self._lock:
            if self._try_atomic_redis_cas_delete(backend, cache_key, owner_token):
                return
            stored = backend.get(cache_key)
            if isinstance(stored, str) and hmac.compare_digest(stored, owner_token):
                backend.delete(cache_key)

    def has_seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently present in the Django cache backend."""
        if not _is_valid_event_id_format(event_id):
            return False
        cache_key = self._make_cache_key(event_id)
        return self._get_backend().get(cache_key) is not None


class NoopPaymosReplayStore:
    """No-op replay store for applications managing webhook deduplication in their own database."""

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        _validate_event_id(event_id)
        return "noop"

    def try_acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        return self.try_acquire_lease(event_id, ttl_seconds=ttl_seconds) is not None

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        return None

    def has_seen(self, event_id: str) -> bool:
        return False
