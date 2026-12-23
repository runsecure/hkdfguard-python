"""What happens to cached values once the key they were encrypted under retires (finding M3): a remote
cache fetches them again, a ProtectedCache re-encrypts them when the ring rotates, and any other
ProtectedCacheBase still raises KeyNotFoundError."""

from __future__ import annotations

import asyncio
import gc
import logging
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from hkdfguard.abstractions import AeadAlgorithm, KeyNotFoundError, KeyRing, KeyTrackingValue, ProtectedCacheBase, ProtectedReadOnlyCache
from hkdfguard.cache import ProtectedCache, ProtectedCacheCollection, RemoteSecretCache, SecretNameMatching, SecretValueSink
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.diagnostics import HkdfGuardEventId, HkdfGuardLog

# --- Helpers ----------------------------------------------------------------------------------


def new_key() -> DataEncryptionKey:
    return DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM))


@pytest.fixture
def ring() -> Iterator[DefaultKeyRing]:
    with DefaultKeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, new_key())
        yield ring


def retire(ring: DefaultKeyRing, version: int) -> None:
    """Drops ``version`` from the ring, as the ring does when a superseded ephemeral key's
    retention runs out."""
    with ring._lock:
        del ring._keys[version]


def rotate(ring: DefaultKeyRing, version: int) -> None:
    """Adds ``version`` as the ring's new current key."""
    ring.add(version, new_key())


def read(cache: ProtectedReadOnlyCache, name: str, size: int = 64) -> str:
    result = bytearray(size)
    return result[: cache.decrypt(name, result)].decode()


async def read_async(cache: ProtectedReadOnlyCache, name: str, size: int = 64) -> str:
    result = bytearray(size)
    return result[: await cache.decrypt_async(name, result)].decode()


class RecordingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


class FakeRemoteSecretCache(RemoteSecretCache):
    """A RemoteSecretCache over an in-memory dict that records every fetch. A secret set with keys
    hands each over with set_key_bytes as well as its whole value."""

    def __init__(self, ring: KeyRing) -> None:
        super().__init__(ring, SecretNameMatching.EXACT)
        self.secrets: dict[str, str] = {}
        self.keys: dict[str, dict[str, str]] = {}
        self.fetches: list[str] = []
        self.fetch_gate: threading.Event | None = None

    def _is_valid_name(self, name: str) -> bool:
        return bool(name)

    def _fetch(self, name: str, value: SecretValueSink) -> None:
        self.fetches.append(name)
        if self.fetch_gate is not None:
            self.fetch_gate.wait(5)
        secret = self.secrets.get(name)
        if secret is not None:
            value.set_text(secret)
        for key, key_value in self.keys.get(name, {}).items():
            value.set_key_bytes(key, bytearray(key_value.encode()))

    def versions(self) -> dict[str, int]:
        return {name.lower(): entry.key_version for name, entry in self._store._entries()}


class KeepingCache(ProtectedCacheBase):
    """A ProtectedCacheBase with nowhere to get a value again: it keeps the default _try_evict_retired."""

    def seed(self, name: str, plaintext: str) -> None:
        self._put_entry(name, self._encrypt_text(name, plaintext))


def versions(cache: ProtectedCacheBase) -> dict[str, int]:
    """Each entry's key version, by name (entries are stored under their canonical, upper-case name)."""
    return {name.lower(): entry.key_version for name, entry in cache._entries()}


# --- RemoteSecretCache ------------------------------------------------------------------------


def test_a_remote_value_under_a_retired_key_is_fetched_again(ring: DefaultKeyRing) -> None:
    cache = FakeRemoteSecretCache(ring)
    cache.secrets["db"] = "first"
    assert read(cache, "db") == "first"

    rotate(ring, 2)
    cache.secrets["db"] = "second"
    assert read(cache, "db") == "first"  # still cached under v1, which still decrypts
    retire(ring, 1)

    assert read(cache, "db") == "second"
    assert cache.fetches == ["db", "db"]
    assert cache.versions() == {"db": 2}
    assert read(cache, "db") == "second"
    assert cache.fetches == ["db", "db"]


def test_every_key_of_a_secret_under_a_retired_key_is_dropped_and_fetched_again_at_once(ring: DefaultKeyRing) -> None:
    cache = FakeRemoteSecretCache(ring)
    cache.secrets["app"] = "whole"
    cache.keys["app"] = {"user": "u1", "password": "p1"}
    assert read(cache, "app#user") == "u1"
    assert read(cache, "app#password") == "p1"

    rotate(ring, 2)
    retire(ring, 1)
    cache.keys["app"] = {"user": "u2", "password": "p2"}

    # A sibling left behind would keep its dead value, since a fetch never replaces a cached key.
    assert read(cache, "app#user") == "u2"
    assert read(cache, "app#password") == "p2"
    assert read(cache, "app") == "whole"
    assert cache.fetches == ["app", "app"]
    assert set(cache.versions().values()) == {2}


def test_a_remote_secret_deleted_since_it_was_cached_is_reported_missing_once_its_key_retires(ring: DefaultKeyRing) -> None:
    cache = FakeRemoteSecretCache(ring)
    cache.secrets["db"] = "value"
    assert read(cache, "db") == "value"

    del cache.secrets["db"]
    rotate(ring, 2)
    retire(ring, 1)

    assert cache.decrypt("db", bytearray(64)) == 0
    assert cache.find_max_decrypted_length("db") is None
    assert cache.versions() == {}


def test_concurrent_readers_of_a_retired_remote_value_share_one_fetch(ring: DefaultKeyRing) -> None:
    cache = FakeRemoteSecretCache(ring)
    cache.secrets["db"] = "first"
    assert read(cache, "db") == "first"
    rotate(ring, 2)
    retire(ring, 1)
    cache.secrets["db"] = "second"

    gate = threading.Event()
    cache.fetch_gate = gate
    with ThreadPoolExecutor(8) as pool:
        results = [pool.submit(read, cache, "db") for _ in range(8)]
        deadline = time.monotonic() + 5
        while len(cache.fetches) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        gate.set()
        assert [r.result(5) for r in results] == ["second"] * 8

    assert cache.fetches == ["db", "db"]


def test_a_remote_value_under_a_retired_key_is_fetched_again_asynchronously(ring: DefaultKeyRing) -> None:
    cache = FakeRemoteSecretCache(ring)
    cache.secrets["db"] = "first"
    assert asyncio.run(read_async(cache, "db")) == "first"

    rotate(ring, 2)
    retire(ring, 1)
    cache.secrets["db"] = "second"

    assert asyncio.run(read_async(cache, "db")) == "second"
    assert asyncio.run(cache.find_max_decrypted_length_async("db")) is not None
    assert cache.fetches == ["db", "db"]


def test_in_a_collection_a_stale_remote_value_is_fetched_again_rather_than_failing_the_lookup(ring: DefaultKeyRing) -> None:
    remote = FakeRemoteSecretCache(ring)
    remote.secrets["db"] = "first"
    other = ProtectedCache(ring)
    other.add("other", "local")
    collection = ProtectedCacheCollection().add(remote).add(other)
    assert read(collection, "db") == "first"

    rotate(ring, 2)
    retire(ring, 1)
    remote.secrets["db"] = "second"

    assert read(collection, "db") == "second"
    assert read(collection, "other") == "local"


# --- ProtectedCacheBase default ---------------------------------------------------------------


def test_a_cache_with_nowhere_to_get_a_value_again_still_raises_key_not_found(ring: DefaultKeyRing) -> None:
    cache = KeepingCache(ring)
    cache.seed("item", "value")
    rotate(ring, 2)
    retire(ring, 1)

    with pytest.raises(KeyNotFoundError):
        cache.decrypt("item", bytearray(64))
    with pytest.raises(KeyNotFoundError):
        asyncio.run(cache.decrypt_async("item", bytearray(64)))
    assert versions(cache) == {"item": 1}  # kept


def test_re_encrypting_skips_values_under_the_current_key_or_a_retired_one(ring: DefaultKeyRing) -> None:
    cache = KeepingCache(ring)
    cache.seed("old", "a")
    rotate(ring, 2)
    cache.seed("current", "b")
    rotate(ring, 3)
    retire(ring, 1)

    assert cache._re_encrypt_under_current_key() == []
    assert versions(cache) == {"old": 1, "current": 3}
    assert read(cache, "current") == "b"


# --- ProtectedCache ---------------------------------------------------------------------------


def test_a_protected_cache_re_encrypts_its_values_when_the_ring_rotates(ring: DefaultKeyRing) -> None:
    cache = ProtectedCache(ring)
    cache.add("one", "first")
    cache.add("two", bytearray(b"second"))

    rotate(ring, 2)
    assert versions(cache) == {"one": 2, "two": 2}

    retire(ring, 1)
    assert read(cache, "one") == "first"
    assert read(cache, "two") == "second"


def test_adding_a_version_that_does_not_supersede_the_current_one_re_encrypts_nothing(ring: DefaultKeyRing) -> None:
    cache = ProtectedCache(ring)
    rotate(ring, 5)
    cache.add("item", "value")

    ring.add(3, new_key())  # older than the current version: not a rotation
    assert versions(cache) == {"item": 5}


def test_a_value_replaced_while_it_is_re_encrypted_keeps_the_replacement(ring: DefaultKeyRing) -> None:
    cache = ProtectedCache(ring)
    cache.add("item", "old")
    original = cache._re_encrypt

    def replace_meanwhile(name: str, entry: KeyTrackingValue) -> KeyTrackingValue:
        replacement = original(name, entry)
        cache.add_or_update("item", "new")
        return replacement

    cache._re_encrypt = replace_meanwhile  # type: ignore[method-assign]
    rotate(ring, 2)

    assert read(cache, "item") == "new"
    assert versions(cache) == {"item": 2}


def test_a_value_that_cannot_be_re_encrypted_is_logged_and_keeps_its_key(ring: DefaultKeyRing) -> None:
    logger = logging.Logger("recording", logging.DEBUG)
    handler = RecordingHandler()
    logger.addHandler(handler)
    cache = ProtectedCache(ring, logger)
    cache.add("good", "fine")
    cache.add("bad", "broken")
    original = cache._re_encrypt

    def fail_for_bad(name: str, entry: KeyTrackingValue) -> KeyTrackingValue:
        if name == "BAD":
            raise RuntimeError("boom")
        return original(name, entry)

    cache._re_encrypt = fail_for_bad  # type: ignore[method-assign]
    rotate(ring, 2)

    assert versions(cache) == {"good": 2, "bad": 1}
    errors = [r for r in handler.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert getattr(errors[0], HkdfGuardLog.EVENT_ID_KEY) == HkdfGuardEventId.OPERATION_FAILED
    assert errors[0].exc_info is not None and str(errors[0].exc_info[1]) == "boom"

    retire(ring, 1)
    assert read(cache, "good") == "fine"
    with pytest.raises(KeyNotFoundError):
        cache.decrypt("bad", bytearray(64))


def test_the_ring_drops_a_protected_caches_callback_once_the_cache_is_collected(ring: DefaultKeyRing) -> None:
    cache = ProtectedCache(ring)
    assert len(ring._rotation_callbacks) == 1

    del cache
    gc.collect()
    rotate(ring, 2)

    assert ring._rotation_callbacks == []
