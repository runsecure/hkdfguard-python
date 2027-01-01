"""Decrypts are counted and their failures logged, and "completed" is logged only once it has."""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import Callable, Iterator

import pytest
from hkdfguard.abstractions import AeadAlgorithm, AuthenticationTagMismatchError, ProtectedReadOnlyCache
from hkdfguard.cache import (
    FilePerSecretCache,
    InvalidSecretDataError,
    ProtectedCache,
    ProtectedCacheCollection,
    RemoteSecretCache,
    SecretJsonBody,
    SecretNameMatching,
    SecretValueSink,
)
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.diagnostics import AttributeNames, HkdfGuardEventId, HkdfGuardLog, HkdfGuardTelemetry, MetricNames, SpanNames
from hkdfguard_test_support import current_user_trust, trusted_directory
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader, NumberDataPoint

Counts = Callable[[], Counter[tuple[str, str]]]
KV2 = ("data", "data")
KV2_ENVELOPE = ("data", "metadata")


@pytest.fixture
def ring() -> Iterator[DefaultKeyRing]:
    with DefaultKeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
        yield ring


@pytest.fixture
def sensitive() -> Iterator[None]:
    HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = True
    yield
    HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = False


@pytest.fixture
def counts() -> Iterator[Counts]:
    """What has been counted in hkdfguard.cache.operations, by operation and result."""
    reader = InMemoryMetricReader()
    provider = MeterProvider(metric_readers=[reader])
    HkdfGuardTelemetry.set_meter_provider(provider)

    def read() -> Counter[tuple[str, str]]:
        data = reader.get_metrics_data()
        counted: Counter[tuple[str, str]] = Counter()
        for resource in data.resource_metrics if data is not None else ():
            for scope in resource.scope_metrics:
                for metric in scope.metrics:
                    for point in metric.data.data_points:
                        if metric.name == MetricNames.Cache.OPERATIONS and isinstance(point, NumberDataPoint):
                            attributes = point.attributes or {}
                            counted[str(attributes[AttributeNames.OPERATION_NAME]), str(attributes[AttributeNames.RESULT])] += int(point.value)
        return counted

    yield read
    HkdfGuardTelemetry.set_meter_provider(None)
    provider.shutdown()


class Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []
        self.logger = logging.Logger("recording", logging.DEBUG)
        self.logger.addHandler(self)

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def events(self) -> list[tuple[int, str]]:
        return [(getattr(r, HkdfGuardLog.EVENT_ID_KEY), r.getMessage()) for r in self.records]

    def shown(self) -> str:
        return "\n".join(f"{r.getMessage()} {r.exc_info[1] if r.exc_info else ''}" for r in self.records)


class FakeRemote(RemoteSecretCache):
    def __init__(self, ring: DefaultKeyRing, logger: logging.Logger) -> None:
        super().__init__(ring, SecretNameMatching.EXACT, logger)
        self.secrets = {"found": "value"}

    def _default_key(self) -> str | None:
        return None

    def _is_valid_name(self, name: str) -> bool:
        return bool(name)

    def _fetch(self, name: str, value: SecretValueSink) -> None:
        if name == "failing":
            raise OSError("boom")
        if name in self.secrets:
            value.set_text(self.secrets[name])


def decrypt(cache: ProtectedReadOnlyCache, name: str, *, asynchronously: bool) -> int:
    result = bytearray(64)
    return asyncio.run(cache.decrypt_async(name, result)) if asynchronously else cache.decrypt(name, result)


def corrupt(cache: ProtectedCache, source: str, target: str) -> None:
    """Puts source's entry under target, where it can't authenticate."""
    entry = cache._get_entry(source)
    assert entry is not None
    cache._put_entry(target, entry)


@pytest.mark.parametrize("asynchronously", [False, True])
def test_every_decrypt_is_counted_once_and_a_failed_one_logged(ring: DefaultKeyRing, counts: Counts, asynchronously: bool) -> None:
    records = Records()
    cache = ProtectedCache(ring, records.logger)
    cache.add("item", "value")
    corrupt(cache, "item", "Db-Password")

    assert decrypt(cache, "item", asynchronously=asynchronously) == 5
    assert decrypt(cache, "missing", asynchronously=asynchronously) == 0
    with pytest.raises(AuthenticationTagMismatchError):
        decrypt(cache, "Db-Password", asynchronously=asynchronously)

    counted = counts()
    assert {result: n for (operation, result), n in counted.items() if operation == SpanNames.Cache.DECRYPT} == {"success": 1, "not_found": 1, "error": 1}
    assert records.events() == [(HkdfGuardEventId.OPERATION_FAILED, f"{SpanNames.Cache.DECRYPT} failed.")]


@pytest.mark.parametrize("asynchronously", [False, True])
def test_a_remote_cache_counts_the_decrypt_and_logs_a_failed_fetch_once(ring: DefaultKeyRing, counts: Counts, asynchronously: bool) -> None:
    records = Records()
    cache = FakeRemote(ring, records.logger)

    assert decrypt(cache, "found", asynchronously=asynchronously) == 5
    assert decrypt(cache, "missing", asynchronously=asynchronously) == 0
    with pytest.raises(OSError, match="boom"):
        decrypt(cache, "failing", asynchronously=asynchronously)

    assert counts() == {(operation, result): 1 for operation in (SpanNames.Cache.POPULATE, SpanNames.Cache.DECRYPT)
                        for result in ("success", "not_found", "error")}
    assert records.events() == [(HkdfGuardEventId.OPERATION_FAILED, f"{SpanNames.Cache.POPULATE} failed.")]


def test_a_remote_caches_failed_decrypt_is_logged_without_its_name(ring: DefaultKeyRing) -> None:
    records = Records()
    cache = FakeRemote(ring, records.logger)
    decrypt(cache, "found", asynchronously=False)
    entry = cache._store._get_entry("found")
    assert entry is not None
    cache._store._put_entry("!db-!password", entry)

    with pytest.raises(AuthenticationTagMismatchError):
        decrypt(cache, "Db-Password", asynchronously=False)

    assert records.events() == [(HkdfGuardEventId.OPERATION_FAILED, f"{SpanNames.Cache.DECRYPT} failed.")]
    assert "password" not in records.shown().lower()


def test_neither_a_collection_nor_a_file_cache_counts_a_decrypt(ring: DefaultKeyRing, counts: Counts) -> None:
    cache = ProtectedCache(ring)
    cache.add("item", "value")
    collection = ProtectedCacheCollection().add(cache)

    assert decrypt(collection, "item", asynchronously=False) == 5
    with trusted_directory() as folder:
        assert FilePerSecretCache(folder, current_user_trust(), ring, DefaultFormatProvider()).decrypt("item", bytearray(8)) == 0
    assert {key: n for key, n in counts().items() if key[0] == SpanNames.Cache.DECRYPT} == {(SpanNames.Cache.DECRYPT, "success"): 1}


def test_completed_is_logged_only_after_the_outcome(ring: DefaultKeyRing, sensitive: None) -> None:
    records = Records()
    cache = ProtectedCache(ring, records.logger)
    cache.add("item", "value")
    with pytest.raises(ValueError, match="already been added"):
        cache.add("item", "value")
    with pytest.raises(ValueError, match="empty"):
        cache.add_or_update("item", "")
    completed, failed = HkdfGuardEventId.SENSITIVE_OPERATION_LOGGED, HkdfGuardEventId.OPERATION_FAILED
    assert [event for event, _ in records.events()] == [completed, failed, failed]

    records = Records()
    remote = FakeRemote(ring, records.logger)
    for name in ("found", "missing"):
        decrypt(remote, name, asynchronously=False)
    with pytest.raises(OSError, match="boom"):
        decrypt(remote, "failing", asynchronously=False)
    assert [event for event, _ in records.events()] == [completed, completed, failed]


def test_a_file_cache_logs_completed_only_for_a_file_it_read(ring: DefaultKeyRing, sensitive: None) -> None:
    records = Records()
    with trusted_directory() as folder:
        cache = FilePerSecretCache(folder, current_user_trust(), ring, DefaultFormatProvider(), records.logger)
        assert cache.decrypt("missing", bytearray(8)) == 0
        (folder / "item").write_text("junk")
        with pytest.raises(ValueError):
            cache.decrypt("item", bytearray(8))
    assert [event for event, _ in records.events()] == [HkdfGuardEventId.SENSITIVE_OPERATION_LOGGED, HkdfGuardEventId.OPERATION_FAILED]


@pytest.mark.parametrize(("body", "refused"), [
    ("{}", True),
    ('{"data":null}', True),
    ('{"data":{"data":{"k":"v"}}}', True),
    ('{"data":{"data":{"k":"v"},"metadata":null}}', True),
    ('{"message":"ok","data":[{"metadata":{}}]}', True),
    ('{"data":{"data":null,"metadata":{}}}', False),
    ('{"data":{"data":{},"metadata":{"version":1}}}', False),
])
def test_capture_keys_refuses_a_body_without_the_required_object(ring: DefaultKeyRing, body: str, refused: bool) -> None:
    sink = SecretValueSink(FakeRemote(ring, Records().logger)._store, "item")
    if refused:
        with pytest.raises(InvalidSecretDataError, match=r"The response body has no 'data\.metadata' object\."):
            SecretJsonBody.capture_keys(body.encode(), sink, KV2, required_object=KV2_ENVELOPE)
    else:
        SecretJsonBody.capture_keys(body.encode(), sink, KV2, required_object=KV2_ENVELOPE)
    SecretJsonBody.capture_keys(b"{}", sink, KV2)  # nothing required: as before


def test_a_required_object_must_be_property_names(ring: DefaultKeyRing) -> None:
    sink = SecretValueSink(FakeRemote(ring, Records().logger)._store, "item")
    with pytest.raises(TypeError):
        SecretJsonBody.capture_keys(b"{}", sink, KV2, required_object=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="required object"):
        SecretJsonBody.capture_keys(b"{}", sink, KV2, required_object=["data", ""])
