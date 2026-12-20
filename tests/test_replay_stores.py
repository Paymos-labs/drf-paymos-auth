"""Tests for InMemoryPaymosReplayStore, DjangoCachePaymosReplayStore, and NoopPaymosReplayStore."""

from __future__ import annotations

import threading
import time

import pytest
from django.core.cache import caches
from django.test import override_settings

from drf_paymos_auth import (
    DjangoCachePaymosReplayStore,
    InMemoryPaymosReplayStore,
    NoopPaymosReplayStore,
    PaymosReplayStore,
)


def test_in_memory_replay_store_ownership_tokens_eviction_and_threads() -> None:
    now = [100.0]
    store = InMemoryPaymosReplayStore(max_entries=2, ttl_seconds=10.0, clock=lambda: now[0])
    assert isinstance(store, PaymosReplayStore)

    tok1 = store.try_acquire_lease("evt_1")
    assert tok1 is not None
    assert store.has_seen("evt_1") is True
    assert store.try_acquire_lease("evt_1") is None

    # Wrong owner token cannot release evt_1
    store.release("evt_1", "wrong-token")
    assert store.has_seen("evt_1") is True

    # Right owner token releases evt_1 cleanly
    store.release("evt_1", tok1)
    assert store.has_seen("evt_1") is False

    # Delayed rollback race: req1 token cannot delete req2 lease after TTL expiry
    tok_a = store.try_acquire_lease("evt_race")
    assert tok_a is not None
    now[0] += 11.0
    tok_b = store.try_acquire_lease("evt_race")
    assert tok_b is not None and tok_b != tok_a
    store.release("evt_race", tok_a)
    assert store.has_seen("evt_race") is True
    store.release("evt_race", tok_b)
    assert store.has_seen("evt_race") is False

    # Replay of older event NEVER refreshes eviction order
    assert store.try_acquire("evt_old") is True
    assert store.try_acquire("evt_mid") is True
    assert store.try_acquire("evt_old") is False  # replay
    assert store.try_acquire("evt_new") is True  # evicts evt_old, NOT evt_mid
    assert store.has_seen("evt_old") is False
    assert store.has_seen("evt_mid") is True
    assert store.has_seen("evt_new") is True

    # Invalid event_id & non-finite clock fail closed
    for bad_id in ("", "   ", " evt_1", "evt_1\n", "evt_1\u2028", "x" * 257):
        with pytest.raises(ValueError):
            store.try_acquire_lease(bad_id)

    bad_clock_store = InMemoryPaymosReplayStore(clock=lambda: float("nan"))
    with pytest.raises(RuntimeError):
        bad_clock_store.try_acquire_lease("evt_nan")

    # Concurrent threads: exactly 1 winner
    conc_store = InMemoryPaymosReplayStore()
    results: list[str | None] = []
    lock = threading.Lock()

    def _worker() -> None:
        tok = conc_store.try_acquire_lease("evt_concurrent")
        with lock:
            results.append(tok)

    threads = [threading.Thread(target=_worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(1 for r in results if r is not None) == 1


def test_django_cache_replay_store_with_locmem_cache() -> None:
    store = DjangoCachePaymosReplayStore(cache_alias="default", ttl_seconds=60.0)
    assert isinstance(store, PaymosReplayStore)

    # Atomic acquire via cache.add()
    tok1 = store.try_acquire_lease("evt_dj_1")
    assert tok1 is not None and tok1.startswith("dj:")
    assert store.has_seen("evt_dj_1") is True
    assert store.try_acquire_lease("evt_dj_1") is None

    # Wrong ownership token cannot delete active lease
    store.release("evt_dj_1", "dj:wrong_token")
    assert store.has_seen("evt_dj_1") is True

    # Matching ownership token deletes active lease
    store.release("evt_dj_1", tok1)
    assert store.has_seen("evt_dj_1") is False

    # Re-acquire after release produces a new ownership token; old token cannot delete new lease
    tok2 = store.try_acquire_lease("evt_dj_1")
    assert tok2 is not None and tok2 != tok1
    store.release("evt_dj_1", tok1)
    assert store.has_seen("evt_dj_1") is True
    store.release("evt_dj_1", tok2)
    assert store.has_seen("evt_dj_1") is False

    # Sub-second TTL expiration works in LocMemCache
    short_tok = store.try_acquire_lease("evt_short_ttl", ttl_seconds=0.05)
    assert short_tok is not None
    time.sleep(0.08)
    assert store.has_seen("evt_short_ttl") is False
    assert store.try_acquire_lease("evt_short_ttl") is not None

    # Special characters (spaces inside event_id, unicode) hashed safely into ASCII cache keys
    assert store.try_acquire("evt:with spaces & unicode_é") is True
    assert store.has_seen("evt:with spaces & unicode_é") is True

    # Secondary cache alias isolation
    sec_store = DjangoCachePaymosReplayStore(cache_alias="secondary", ttl_seconds=60.0)
    assert sec_store.has_seen("evt_dj_1") is False
    assert sec_store.try_acquire("evt_sec_only") is True
    assert store.has_seen("evt_sec_only") is False

    # Respects @override_settings(CACHES=...) dynamically
    with override_settings(
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                "LOCATION": "drf-paymos-auth-override-cache",
            }
        }
    ):
        assert store.has_seen("evt_short_ttl") is False
        assert store.try_acquire("evt_override") is True
        assert caches["default"].get(store._make_cache_key("evt_override")) is not None

    # Validation errors on bad config / event_id
    with pytest.raises(ValueError):
        DjangoCachePaymosReplayStore(cache_alias="bad alias")
    with pytest.raises(ValueError):
        DjangoCachePaymosReplayStore(key_prefix="bad prefix ")
    with pytest.raises(ValueError):
        DjangoCachePaymosReplayStore(ttl_seconds=0)
    with pytest.raises(ValueError):
        store.try_acquire_lease("")


def test_noop_replay_store() -> None:
    store = NoopPaymosReplayStore()
    assert isinstance(store, PaymosReplayStore)
    assert store.try_acquire_lease("evt_noop") == "noop"
    assert store.try_acquire_lease("evt_noop") == "noop"
    assert store.has_seen("evt_noop") is False
    store.release("evt_noop", "noop")
    with pytest.raises(ValueError):
        store.try_acquire_lease("   ")


def test_h3_django_cache_store_passes_strict_int_timeout_for_non_locmem() -> None:
    seen_timeouts: list[object] = []

    class StrictIntTimeoutCache:
        def __init__(self) -> None:
            self._data: dict[str, str] = {}

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
                raise TypeError(f"Expected int >= 1 timeout, got {type(timeout).__name__}({timeout!r})")
            seen_timeouts.append(timeout)
            if key in self._data:
                return False
            self._data[key] = value
            return True

        def get(self, key: str) -> str | None:
            return self._data.get(key)

        def delete(self, key: str) -> None:
            self._data.pop(key, None)

    strict_cache = StrictIntTimeoutCache()
    store = DjangoCachePaymosReplayStore(cache=strict_cache, ttl_seconds=86_400.0)
    assert store.try_acquire_lease("evt_int_default") is not None
    assert store.try_acquire_lease("evt_int_float", ttl_seconds=300.2) is not None
    assert store.try_acquire_lease("evt_int_subsec", ttl_seconds=0.05) is not None
    assert seen_timeouts == [86_400, 301, 1]
    assert all(type(t) is int and t >= 1 for t in seen_timeouts)


def test_m1_django_cache_store_redis_atomic_lua_cas_delete_and_locking() -> None:
    # 1. Django built-in django.core.cache.backends.redis.RedisCache shape
    raw_redis_storage: dict[str, bytes] = {}
    eval_calls: list[tuple[str, int, str, bytes]] = []

    class FakeRedisPyClient:
        def eval(self, script: str, numkeys: int, key: str, expected_val: bytes) -> int:
            eval_calls.append((script, numkeys, key, expected_val))
            if raw_redis_storage.get(key) == expected_val:
                del raw_redis_storage[key]
                return 1
            return 0

    class FakeSerializer:
        def dumps(self, value: str) -> bytes:
            return b"ser:" + value.encode("utf-8")

    class FakeInnerRedisClientWrapper:
        def __init__(self) -> None:
            self._serializer = FakeSerializer()
            self._redis = FakeRedisPyClient()

        def get_client(self, key: str, *, write: bool = False) -> FakeRedisPyClient:
            assert write is True
            return self._redis

    class FakeDjangoRedisCache:
        def __init__(self) -> None:
            self._cache = FakeInnerRedisClientWrapper()

        def make_and_validate_key(self, key: str) -> str:
            return f":1:{key}"

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            assert type(timeout) is int and timeout >= 1
            full = self.make_and_validate_key(key)
            if full in raw_redis_storage:
                return False
            raw_redis_storage[full] = self._cache._serializer.dumps(value)
            return True

        def get(self, key: str) -> str | None:
            raw = raw_redis_storage.get(self.make_and_validate_key(key))
            return raw[4:].decode("utf-8") if raw is not None else None

        def delete(self, key: str) -> None:
            raise AssertionError("Non-atomic delete() must not be called when Redis Lua CAS-delete is available")

    dj_redis = FakeDjangoRedisCache()
    store1 = DjangoCachePaymosReplayStore(cache=dj_redis, ttl_seconds=60.0)
    tok = store1.try_acquire_lease("evt_redis_1")
    assert tok is not None
    # Mismatched token runs Lua CAS-delete and leaves key untouched
    store1.release("evt_redis_1", "dj:wrong")
    assert store1.has_seen("evt_redis_1") is True
    assert len(eval_calls) == 1
    assert 'redis.call("GET", KEYS[1]) == ARGV[1]' in eval_calls[0][0]
    # Matching token deletes key atomically via Lua
    store1.release("evt_redis_1", tok)
    assert store1.has_seen("evt_redis_1") is False
    assert len(eval_calls) == 2

    # 2. django-redis (django_redis.cache.RedisCache) shape
    djredis_storage: dict[str, bytes] = {}
    djredis_eval_calls: list[tuple[str, int, str, bytes]] = []

    class FakeDjangoRedisPyClient:
        def eval(self, script: str, numkeys: int, key: str, expected_val: bytes) -> int:
            djredis_eval_calls.append((script, numkeys, key, expected_val))
            if djredis_storage.get(key) == expected_val:
                del djredis_storage[key]
                return 1
            return 0

    class FakeDjangoRedisBackendClient:
        def __init__(self) -> None:
            self._redis = FakeDjangoRedisPyClient()

        def get_client(self, *, write: bool = False) -> FakeDjangoRedisPyClient:
            assert write is True
            return self._redis

        def encode(self, value: str) -> bytes:
            return b"enc:" + value.encode("utf-8")

    class FakeDjangoRedisPackageCache:
        def __init__(self) -> None:
            self.client = FakeDjangoRedisBackendClient()

        def make_key(self, key: str) -> str:
            return f"djredis:1:{key}"

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            assert type(timeout) is int and timeout >= 1
            full = self.make_key(key)
            if full in djredis_storage:
                return False
            djredis_storage[full] = self.client.encode(value)
            return True

        def get(self, key: str) -> str | None:
            raw = djredis_storage.get(self.make_key(key))
            return raw[4:].decode("utf-8") if raw is not None else None

        def delete(self, key: str) -> None:
            raise AssertionError("Non-atomic delete() must not be called for django-redis backend")

    store2 = DjangoCachePaymosReplayStore(cache=FakeDjangoRedisPackageCache(), ttl_seconds=60.0)
    tok2 = store2.try_acquire_lease("evt_djredis_1")
    assert tok2 is not None
    store2.release("evt_djredis_1", "dj:wrong")
    assert store2.has_seen("evt_djredis_1") is True
    store2.release("evt_djredis_1", tok2)
    assert store2.has_seen("evt_djredis_1") is False
    assert len(djredis_eval_calls) == 2


def test_r2_l1_django_cache_store_falls_back_on_herd_shard_and_acl_eval() -> None:
    # 1. django-redis HerdClient (exposes callable _pack) skips Lua and uses locked get()+delete()
    herd_data: dict[str, str] = {}
    herd_eval_called = [False]

    class FakeHerdRedis:
        def eval(self, *args: object, **kwargs: object) -> int:
            herd_eval_called[0] = True
            return 0

    class FakeHerdClient:
        def _pack(self, value: object, timeout: object) -> tuple[object, object]:
            return (value, timeout)

        def get_client(self, *, write: bool = False) -> FakeHerdRedis:
            return FakeHerdRedis()

        def encode(self, value: str) -> bytes:
            return value.encode("utf-8")

    class FakeHerdCache:
        def __init__(self) -> None:
            self.client = FakeHerdClient()

        def make_key(self, key: str) -> str:
            return f"herd:{key}"

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            if key in herd_data:
                return False
            herd_data[key] = value
            return True

        def get(self, key: str) -> str | None:
            return herd_data.get(key)

        def delete(self, key: str) -> None:
            herd_data.pop(key, None)

    herd_store = DjangoCachePaymosReplayStore(cache=FakeHerdCache(), ttl_seconds=60.0)
    tok_h = herd_store.try_acquire_lease("evt_herd")
    assert tok_h is not None
    herd_store.release("evt_herd", "dj:wrong")
    assert herd_store.has_seen("evt_herd") is True
    herd_store.release("evt_herd", tok_h)
    assert herd_store.has_seen("evt_herd") is False
    assert herd_eval_called[0] is False

    # 2. django-redis ShardClient (get_client raises TypeError without key) falls back cleanly
    shard_data: dict[str, str] = {}

    class FakeShardClient:
        def get_client(self, key: str, *, write: bool = False) -> object:
            return object()

        def encode(self, value: str) -> bytes:
            return value.encode("utf-8")

    class FakeShardCache:
        def __init__(self) -> None:
            self.client = FakeShardClient()

        def make_key(self, key: str) -> str:
            return f"shard:{key}"

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            if key in shard_data:
                return False
            shard_data[key] = value
            return True

        def get(self, key: str) -> str | None:
            return shard_data.get(key)

        def delete(self, key: str) -> None:
            shard_data.pop(key, None)

    shard_store = DjangoCachePaymosReplayStore(cache=FakeShardCache(), ttl_seconds=60.0)
    tok_s = shard_store.try_acquire_lease("evt_shard")
    assert tok_s is not None
    shard_store.release("evt_shard", tok_s)
    assert shard_store.has_seen("evt_shard") is False

    # 3. ACL-disabled EVAL on Django RedisCache falls back cleanly to locked get()+delete()
    acl_data: dict[str, str] = {}

    class FakeAclRedisPy:
        def eval(self, *args: object, **kwargs: object) -> int:
            raise PermissionError("NOPERM this user has no permissions to run the 'eval' command")

    class FakeAclInner:
        class _serializer:
            @staticmethod
            def dumps(val: str) -> bytes:
                return val.encode("utf-8")

        def get_client(self, key: str, *, write: bool = False) -> FakeAclRedisPy:
            return FakeAclRedisPy()

    class FakeAclRedisCache:
        def __init__(self) -> None:
            self._cache = FakeAclInner()

        def make_and_validate_key(self, key: str) -> str:
            return f":1:{key}"

        def add(self, key: str, value: str, timeout: object = None) -> bool:
            if key in acl_data:
                return False
            acl_data[key] = value
            return True

        def get(self, key: str) -> str | None:
            return acl_data.get(key)

        def delete(self, key: str) -> None:
            acl_data.pop(key, None)

    acl_store = DjangoCachePaymosReplayStore(cache=FakeAclRedisCache(), ttl_seconds=60.0)
    tok_a = acl_store.try_acquire_lease("evt_acl")
    assert tok_a is not None
    acl_store.release("evt_acl", "dj:wrong")
    assert acl_store.has_seen("evt_acl") is True
    acl_store.release("evt_acl", tok_a)
    assert acl_store.has_seen("evt_acl") is False


