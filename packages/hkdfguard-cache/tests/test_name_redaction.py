"""No failure a cache logs or traces names a secret while sensitive logging is off; what it raises still does."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from hkdfguard.abstractions import AeadAlgorithm, KeyNotFoundError
from hkdfguard.cache import FilePerSecretCache, ProtectedCache, ProtectedCacheCollection, RemoteSecretCache, SecretNameMatching, SecretValueSink
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.diagnostics import HkdfGuardTelemetry, SpanNames
from hkdfguard_test_support import current_user_trust, trusted_directory
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode


def new_key() -> DataEncryptionKey:
    return DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM))


@pytest.fixture
def ring() -> Iterator[DefaultKeyRing]:
    with DefaultKeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, new_key())
        yield ring


class Shown:
    """Everything logged, formatted with its exception, and every finished span."""

    def __init__(self, exporter: InMemorySpanExporter) -> None:
        self.exporter = exporter
        self.lines: list[str] = []
        self.logger = logging.Logger("recording", logging.DEBUG)
        handler = logging.Handler()
        handler.emit = lambda record: self.lines.append(handler.format(record))  # type: ignore[method-assign]
        self.logger.addHandler(handler)

    @property
    def spans(self) -> str:
        return "".join(span.to_json() for span in self.exporter.get_finished_spans())

    def assert_failed_without(self, *names: str) -> None:
        assert self.lines and "[redacted]" in self.spans
        for name in names:
            assert name.lower() not in "".join(self.lines).lower()
            assert name.lower() not in self.spans.lower()


@pytest.fixture
def shown() -> Iterator[Shown]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    HkdfGuardTelemetry.set_tracer_provider(provider)
    yield Shown(exporter)
    HkdfGuardTelemetry.set_tracer_provider(None)


@pytest.fixture
def sensitive() -> Iterator[None]:
    HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = True
    yield
    HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = False


class FailingRemote(RemoteSecretCache):
    """Every fetch fails, quoting the name asked for as a store's client might."""

    def _default_key(self) -> str | None:
        return "value"

    def _is_valid_name(self, name: str) -> bool:
        return True

    def _fetch(self, name: str, value: SecretValueSink) -> None:
        raise ConnectionError(f"GET /v1/secret/{name} failed ({name.replace('/', '%2F')})")


def test_a_duplicate_add(ring: DefaultKeyRing, shown: Shown) -> None:
    cache = ProtectedCache(ring, shown.logger)
    cache.add("Orders-Db", "x")
    with pytest.raises(ValueError, match="orders-db"):
        cache.add("orders-db", "y")

    shown.assert_failed_without("orders-db")
    assert "[redacted]" in shown.lines[0]


@pytest.mark.usefixtures("sensitive")
def test_a_duplicate_add_is_named_while_sensitive_logging_is_on(ring: DefaultKeyRing, shown: Shown) -> None:
    cache = ProtectedCache(ring, shown.logger)
    cache.add("orders-db", "x")
    with pytest.raises(ValueError, match="orders-db"):
        cache.add("orders-db", "y")

    assert "An item with the name 'orders-db'" in "".join(shown.lines)
    assert "[redacted]" not in shown.spans


def test_a_value_that_cannot_be_re_encrypted(ring: DefaultKeyRing, shown: Shown, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = ProtectedCache(ring, shown.logger)
    cache.add("orders-db", "x")

    def fail(name: str, *_: object) -> None:
        raise RuntimeError(f"{name} failed")

    monkeypatch.setattr(cache, "_re_encrypt", fail)
    ring.add(2, new_key())

    shown.assert_failed_without("orders-db")
    (span,) = (s for s in shown.exporter.get_finished_spans() if s.name == SpanNames.Cache.RE_ENCRYPT)
    assert span.status.status_code is StatusCode.ERROR


@pytest.mark.parametrize("use_async", [False, True])
def test_a_remote_fetch_alone_and_through_collections(ring: DefaultKeyRing, shown: Shown, use_async: bool) -> None:
    remote = FailingRemote(ring, SecretNameMatching.EXACT, shown.logger)
    outer = ProtectedCacheCollection().add(ProtectedCacheCollection().add(remote))
    for cache in (remote, outer):
        with pytest.raises(ConnectionError, match="team/Orders"):
            if use_async:
                asyncio.run(cache.decrypt_async("team/Orders#Db-Key", bytearray(8)))
            else:
                cache.decrypt("team/Orders#Db-Key", bytearray(8))

    shown.assert_failed_without("team/Orders", "team%2FOrders", "team/!orders", "Db-Key")


def test_a_file_whose_path_is_the_name(ring: DefaultKeyRing, shown: Shown) -> None:
    with trusted_directory() as folder:
        path = Path(folder) / "orders-db"
        path.write_text("x" * (FilePerSecretCache.MAX_FILE_LENGTH + 1))
        path.chmod(0o600)
        cache = FilePerSecretCache(folder, current_user_trust(), ring, DefaultFormatProvider(), shown.logger)
        with pytest.raises(OSError, match="orders-db"):
            cache.decrypt("orders-db", bytearray(8))

    shown.assert_failed_without("orders-db")


def test_the_exception_raised_is_the_original(ring: DefaultKeyRing) -> None:
    cache = ProtectedCache(ring)
    cache.add("orders-db", "x")
    with ring._lock:
        del ring._keys[1]
    with pytest.raises(KeyNotFoundError) as raised:
        cache.decrypt("orders-db", bytearray(8))
    assert type(raised.value) is KeyNotFoundError and raised.value.__traceback__ is not None
