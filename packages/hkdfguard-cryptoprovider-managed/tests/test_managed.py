from __future__ import annotations

import asyncio
import base64
import inspect
import io
import logging
import os
import re
import struct
import subprocess
import sys
import threading
from collections.abc import Buffer, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    AuthenticationTagMismatchError,
    CryptographicError,
    EncryptedFormatError,
    EncryptedFormatProvider,
    EncryptionLimitReachedError,
    KeyNotFoundError,
    KeyTrackingValue,
    ObjectClosedError,
    PlatformNotSupportedError,
    ProtectedConfigurationPurpose,
    WritableBuffer,
)
from hkdfguard.cryptoprovider.managed import (
    AesGcmCryptoSession,
    EncryptionBudget,
    InMemoryCryptoProvider,
    ManagedCryptoProviderFactory,
    PipelineDataProtector,
    create_session,
    derive_chacha20_poly1305_key,
)
from hkdfguard.diagnostics import AttributeNames, EventNames, HkdfGuardEventId, HkdfGuardLog, HkdfGuardTelemetry, SpanNames
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

# --- Helpers ----------------------------------------------------------------------------------


class RecordingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []
        self._records_lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        with self._records_lock:
            self.records.append(record)

    def with_event_id(self, event_id: int) -> list[logging.LogRecord]:
        with self._records_lock:
            return [r for r in self.records if getattr(r, HkdfGuardLog.EVENT_ID_KEY, None) == event_id]


def recording_logger() -> tuple[logging.Logger, RecordingHandler]:
    logger = logging.Logger(f"recording-{id(object())}", logging.DEBUG)
    handler = RecordingHandler()
    logger.addHandler(handler)
    return logger, handler


class TestFormatProvider(EncryptedFormatProvider):
    """enc::v{version}::{value}, minimally - the real one lives in hkdfguard-dataencryptionkey."""

    __test__ = False
    _FORMAT = re.compile(r"enc::v(-?\d+)::([A-Za-z0-9+/]*={0,2})")

    def format(self, key_version: int, value: Buffer) -> str:
        return f"enc::v{key_version}::{bytes(value).decode('ascii')}"

    def parse(self, encrypted: str) -> KeyTrackingValue:
        match = self._FORMAT.fullmatch(encrypted)
        if match is None:
            raise EncryptedFormatError("Invalid encrypted format.")
        return KeyTrackingValue(int(match.group(1)), match.group(2).encode("ascii"))

    def get_max_decrypted_length(self, encrypted: str) -> int:
        return AeadValue.get_max_plaintext_length(len(self.parse(encrypted).value))


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    HkdfGuardTelemetry.set_tracer_provider(provider)
    yield exporter
    HkdfGuardTelemetry.set_tracer_provider(None)


def finished(exporter: InMemorySpanExporter, name: str) -> list:  # type: ignore[type-arg]
    return [s for s in exporter.get_finished_spans() if s.name == name]


def round_trip(session: AesGcmCryptoSession, plaintext: bytes = b"top secret", aad: bytes = b"") -> bytes:
    encrypted = bytearray(len(plaintext) + 28)
    written = session.encrypt(bytearray(plaintext), encrypted, aad=aad)
    decrypted = bytearray(len(plaintext))
    assert session.decrypt(encrypted[:written], decrypted, aad=aad) == len(plaintext)
    return bytes(decrypted)


def provider_round_trip(provider: InMemoryCryptoProvider, plaintext: bytes = b"top secret", aad: bytes = b"") -> bytes:
    value = bytearray(provider.get_value_buffer_length(len(plaintext)))
    written = provider.encrypt(bytearray(plaintext), aad, value)
    assert written == len(value) == AeadValue.get_length(len(plaintext))
    assert AeadValue.is_canonical(value)
    decrypted = bytearray(provider.get_max_plaintext_length(written))
    length = provider.decrypt(value, aad, decrypted)
    return bytes(decrypted[:length])


# --- EncryptionBudget -------------------------------------------------------------------------


def test_budget_defaults_are_half_and_one_eighth_of_the_nist_limit() -> None:
    budget = EncryptionBudget()
    assert (budget.limit, budget.warning_threshold, budget.count) == (1 << 31, 1 << 28, 0)


def test_budget_warns_exactly_once_at_the_threshold_and_stops_at_the_limit() -> None:
    budget = EncryptionBudget(warning_threshold=3, limit=4)

    assert [budget.consume() for _ in range(4)] == [False, False, True, False]
    with pytest.raises(EncryptionLimitReachedError, match="limit of 4"):
        budget.consume()
    assert budget.count == 4


def test_budget_under_concurrency_never_exceeds_the_limit() -> None:
    budget = EncryptionBudget(warning_threshold=1, limit=1000)

    def worker() -> int:
        successes = 0
        for _ in range(500):
            try:
                budget.consume()
                successes += 1
            except CryptographicError:
                pass
        return successes

    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(lambda _: worker(), range(8))) == 1000
    assert budget.count == 1000


@pytest.mark.parametrize(("threshold", "limit"), [(0, 10), (11, 10), (1, 0)])
def test_budget_refuses_an_invalid_threshold_or_limit(threshold: int, limit: int) -> None:
    with pytest.raises(ValueError):
        EncryptionBudget(threshold, limit)


# --- AesGcmCryptoSession ----------------------------------------------------------------------


def session() -> AesGcmCryptoSession:
    return AesGcmCryptoSession(bytearray(os.urandom(32)))


def test_session_round_trips_with_and_without_aad() -> None:
    cipher = session()
    assert round_trip(cipher) == b"top secret"
    assert round_trip(cipher, aad=b"context") == b"top secret"
    assert round_trip(cipher, bytes(11)) == bytes(11)


def test_session_decrypts_the_nist_gcm_test_vector_in_the_shared_layout() -> None:
    # NIST GCM spec, test case 16 (AES-256, 96-bit IV, with AAD), stored as nonce | ciphertext | tag -
    # the layout every port writes.
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    plaintext = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    stored = bytes.fromhex("cafebabefacedbaddecaf888"
                           "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
                           "76fc6ece0f4e1768cddf8853bb2d551b")

    decrypted = bytearray(len(plaintext))
    assert AesGcmCryptoSession(bytearray(key)).decrypt(stored, decrypted, aad=aad) == len(plaintext)
    assert decrypted == plaintext


def test_session_decrypt_with_wrong_aad_or_tampered_ciphertext_fails_and_reveals_nothing() -> None:
    cipher = session()
    encrypted = bytearray(11 + 28)
    cipher.encrypt(bytearray(b"hello world"), encrypted, aad=b"correct")

    result = bytearray(11)
    with pytest.raises(AuthenticationTagMismatchError):
        cipher.decrypt(encrypted, result, aad=b"wrong")
    assert result == bytearray(11)

    encrypted[15] ^= 0xFF
    with pytest.raises(AuthenticationTagMismatchError):
        cipher.decrypt(encrypted, result, aad=b"correct")


def test_session_refuses_bad_buffers_and_keys() -> None:
    cipher = session()
    with pytest.raises(ValueError, match="too small"):
        cipher.encrypt(bytearray(b"hello world"), bytearray(11))
    with pytest.raises(ValueError, match="too short"):
        cipher.decrypt(bytes(10), bytearray(4))
    encrypted = bytearray(11 + 28)
    cipher.encrypt(bytearray(b"hello world"), encrypted)
    with pytest.raises(ValueError, match="too small"):
        cipher.decrypt(encrypted, bytearray(10))
    with pytest.raises(ValueError):
        AesGcmCryptoSession(bytearray(os.urandom(10)))
    with pytest.raises(ValueError):
        AesGcmCryptoSession(bytearray(32))


def test_session_empty_plaintext_is_an_authenticated_empty_message() -> None:
    cipher = session()
    encrypted = bytearray(28)

    assert cipher.encrypt(bytearray(), encrypted, aad=b"aad") == 28
    assert cipher.decrypt(encrypted, bytearray(), aad=b"aad") == 0
    with pytest.raises(AuthenticationTagMismatchError):
        cipher.decrypt(encrypted, bytearray(), aad=b"other")


def test_session_close_zeroes_the_key_and_refuses_later_use() -> None:
    key = bytearray(os.urandom(32))
    cipher = AesGcmCryptoSession(key)
    plaintext = bytearray(b"secret")

    cipher.close()
    cipher.close()

    assert key == bytearray(32)
    assert cipher.try_encrypt(bytearray(b"still here"), bytearray(64)) is None
    assert cipher.try_decrypt(bytes(40), bytearray(12)) is None
    with pytest.raises(ObjectClosedError):
        cipher.encrypt(plaintext, bytearray(64))
    assert plaintext == bytearray(6)
    with pytest.raises(ObjectClosedError):
        cipher.decrypt(bytes(40), bytearray(12))


def test_try_encrypt_on_a_closed_session_leaves_the_plaintext_and_the_count_untouched() -> None:
    budget = EncryptionBudget()
    cipher = AesGcmCryptoSession(bytearray(os.urandom(32)), budget)
    cipher.close()
    plaintext = bytearray(b"still here")

    assert cipher.try_encrypt(plaintext, bytearray(64)) is None
    assert plaintext == b"still here"
    assert budget.count == 0


def test_session_concurrent_operations_each_round_trip_under_their_own_nonce() -> None:
    cipher = session()
    nonces: set[bytes] = set()
    lock = threading.Lock()

    def worker(w: int) -> None:
        encrypted = bytearray(4 + 28)
        decrypted = bytearray(4)
        for i in range(300):
            value = w * 1000 + i
            aad = struct.pack(">i", w)
            cipher.encrypt(bytearray(struct.pack(">i", value)), encrypted, aad=aad)
            with lock:
                assert bytes(encrypted[:12]) not in nonces
                nonces.add(bytes(encrypted[:12]))
            cipher.decrypt(encrypted, decrypted, aad=aad)
            assert struct.unpack(">i", decrypted)[0] == value

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(worker, range(8)))
    assert len(nonces) == 2400


class PausedCipher:
    """A cipher that keeps the caller's key buffer rather than a copy, as ``cryptography`` may, and
    stops inside each operation until told to go on, noting what the key then holds."""

    def __init__(self, key: bytearray) -> None:
        self._key = key
        self.entered = threading.Event()
        self.go_on = threading.Event()
        self.key_used: bytes | None = None

    def encrypt_into(self, _nonce: bytes, _data: memoryview, _aad: memoryview, _output: memoryview) -> None:
        self.entered.set()
        assert self.go_on.wait(10)
        self.key_used = bytes(self._key)

    decrypt_into = encrypt_into


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_session_close_zeroes_the_key_only_once_no_operation_is_using_it(operation: str) -> None:
    dek = os.urandom(32)
    cipher = AesGcmCryptoSession(bytearray(dek))
    paused = PausedCipher(cipher._key_buffer)
    cipher._aes = paused  # type: ignore[assignment]

    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(cipher.encrypt, bytearray(4), bytearray(32)) if operation == "encrypt" else pool.submit(cipher.decrypt, bytes(32), bytearray(4))
        try:
            assert paused.entered.wait(10)
            cipher.close()  # returns without waiting
            assert cipher.closed
            assert cipher.try_encrypt(bytearray(4), bytearray(32)) is None
            assert cipher._key_buffer == dek
        finally:
            paused.go_on.set()
        running.result(10)

    assert paused.key_used == dek
    assert cipher._key_buffer == bytearray(32)


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_pipeline_close_leaves_a_running_encrypts_key_until_it_finishes(algorithm: AeadAlgorithm) -> None:
    protector = PipelineDataProtector(TestFormatProvider(), 1, algorithm)
    session = protector._session
    assert session is not None
    key = bytes(session._key_buffer)
    paused = PausedCipher(session._key_buffer)
    session._aes = paused  # type: ignore[assignment]

    with ThreadPoolExecutor(1) as pool:
        running = pool.submit(protector.encrypt, "value", "name")
        try:
            assert paused.entered.wait(10)
            protector.close()
        finally:
            paused.go_on.set()
        running.result(10)

    assert paused.key_used == key
    assert session._key_buffer == bytearray(32)
    assert protector._key_buffer == bytearray(32)


def test_session_failed_operations_dont_keep_the_key_past_close() -> None:
    cipher = session()
    with pytest.raises(ValueError, match="too small"):
        cipher.encrypt(bytearray(4), bytearray(4))
    with pytest.raises(ValueError, match="too short"):
        cipher.decrypt(bytes(4), bytearray(4))
    with pytest.raises(AuthenticationTagMismatchError):
        cipher.decrypt(bytes(40), bytearray(12))

    cipher.close()

    assert cipher._key_buffer == bytearray(32)


# --- InMemoryCryptoProvider -------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
@pytest.mark.parametrize("plaintext", [b"", b"x", b"top secret", os.urandom(3000)])
def test_in_memory_provider_round_trips_in_the_value_form(algorithm: AeadAlgorithm, plaintext: bytes) -> None:
    with InMemoryCryptoProvider.create(algorithm) as provider:
        assert provider.algorithm is algorithm
        assert provider_round_trip(provider, plaintext, b"aad") == plaintext


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_in_memory_provider_values_are_what_the_session_seals_in_base64(algorithm: AeadAlgorithm) -> None:
    dek = os.urandom(32)
    with InMemoryCryptoProvider._from_dek(algorithm, bytearray(dek)) as provider:
        value = bytearray(provider.get_value_buffer_length(5))
        provider.encrypt(bytearray(b"hello"), b"aad", value)
    session = create_session(algorithm, bytearray(dek))
    result = bytearray(5)
    assert session.decrypt(base64.b64decode(value, validate=True), result, aad=b"aad") == 5
    assert result == b"hello"
    session.close()


def test_in_memory_provider_refuses_another_algorithm_another_key_and_another_aad() -> None:
    dek = os.urandom(32)
    with (InMemoryCryptoProvider._from_dek(AeadAlgorithm.AES_256_GCM, bytearray(dek)) as aes,
          InMemoryCryptoProvider._from_dek(AeadAlgorithm.CHACHA20_POLY1305, bytearray(dek)) as chacha,
          InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM) as other):
        value = bytearray(aes.get_value_buffer_length(5))
        aes.encrypt(bytearray(b"hello"), b"aad", value)
        for provider, aad in ((chacha, b"aad"), (other, b"aad"), (aes, b"other")):
            result = bytearray(b"\xaa" * 8)
            with pytest.raises(AuthenticationTagMismatchError):
                provider.decrypt(value, aad, result)
            assert result[:5] == bytes(5)


@pytest.mark.parametrize("value", [b"", b"enc::v1::" + base64.b64encode(bytes(30)), base64.b64encode(bytes(30)) + b"\n",
                                   base64.b64encode(bytes(31)).rstrip(b"="), base64.b64encode(bytes(27))])
def test_in_memory_provider_refuses_a_value_that_isnt_canonical(value: bytes) -> None:
    with InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM) as provider, pytest.raises(ValueError, match="malformed"):
        provider.decrypt(value, b"", bytearray(64))


def test_in_memory_provider_refuses_a_small_value_buffer_zeroing_the_plaintext_and_sparing_the_budget() -> None:
    with InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM) as provider:
        plaintext = bytearray(b"top secret")
        with pytest.raises(ValueError, match="too small"):
            provider.encrypt(plaintext, b"", bytearray(provider.get_value_buffer_length(10) - 1))
        assert plaintext == bytearray(10)
        assert provider.encryption_count == 0


def test_in_memory_provider_lengths_are_the_value_forms() -> None:
    with InMemoryCryptoProvider.create(AeadAlgorithm.CHACHA20_POLY1305) as provider:
        for n in (0, 1, 2, 3, 100):
            assert provider.get_value_buffer_length(n) == AeadValue.get_length(n)
            assert provider.get_max_plaintext_length(AeadValue.get_length(n)) == AeadValue.get_max_plaintext_length(AeadValue.get_length(n))


def test_in_memory_provider_encrypt_past_the_keys_limit_fails_while_decrypt_still_works() -> None:
    with InMemoryCryptoProvider(AeadAlgorithm.AES_256_GCM, bytearray(os.urandom(32)), EncryptionBudget(1, 2)) as provider:
        value = bytearray(provider.get_value_buffer_length(5))
        provider.encrypt(bytearray(b"value"), b"", value)
        provider.encrypt(bytearray(b"value"), b"", bytearray(len(value)))

        plaintext = bytearray(b"value")
        with pytest.raises(EncryptionLimitReachedError, match="must be rotated"):
            provider.encrypt(plaintext, b"", bytearray(len(value)))
        assert plaintext == bytearray(5)
        assert provider.encryption_count == 2
        result = bytearray(8)
        assert provider.decrypt(value, b"", result) == 5
        assert result[:5] == b"value"


@pytest.mark.parametrize(("algorithm", "name"), [(AeadAlgorithm.AES_256_GCM, "Aes256Gcm"), (AeadAlgorithm.CHACHA20_POLY1305, "ChaCha20Poly1305")])
def test_spans_name_the_algorithm(spans: InMemorySpanExporter, algorithm: AeadAlgorithm, name: str) -> None:
    session = create_session(algorithm, bytearray(range(1, 33)))
    sealed = bytearray(64)
    written = session.encrypt(bytearray(b"secret"), sealed)
    session.decrypt(sealed[:written], bytearray(64))
    for span_name in (SpanNames.CryptoProviderManaged.ENCRYPT, SpanNames.CryptoProviderManaged.DECRYPT):
        (span,) = finished(spans, span_name)
        assert span.attributes is not None and span.attributes[AttributeNames.ALGORITHM] == name


def test_crossing_the_warning_threshold_raises_one_event_and_one_log_entry(spans: InMemorySpanExporter) -> None:
    logger, handler = recording_logger()
    with InMemoryCryptoProvider(AeadAlgorithm.CHACHA20_POLY1305, bytearray(os.urandom(32)), EncryptionBudget(2, 7919), logger) as provider:
        for _ in range(4):
            provider.encrypt(bytearray(b"value"), b"", bytearray(64))

    warnings = [e for s in finished(spans, SpanNames.CryptoProviderManaged.ENCRYPT) for e in s.events
                if e.name == EventNames.ENCRYPTION_BUDGET_WARNING]
    assert len(warnings) == 1
    assert warnings[0].attributes[AttributeNames.ENCRYPTION_COUNT] == 2
    assert warnings[0].attributes[AttributeNames.ENCRYPTION_LIMIT] == 7919
    (entry,) = handler.with_event_id(HkdfGuardEventId.ENCRYPTION_BUDGET_WARNING)
    assert entry.levelno == logging.WARNING
    assert "2 encryptions of its 7919" in entry.getMessage()


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_in_memory_provider_close_zeroes_the_key_and_refuses_later_use_zeroing_the_plaintext(algorithm: AeadAlgorithm) -> None:
    provider = InMemoryCryptoProvider.create(algorithm)
    value = bytearray(provider.get_value_buffer_length(5))
    provider.encrypt(bytearray(b"value"), b"", value)
    session = provider._current_session
    assert session is not None
    key = session._key_buffer

    provider.close()
    provider.close()
    assert key == bytearray(32)
    assert provider._current_session is None
    plaintext = bytearray(b"top secret")
    with pytest.raises(ObjectClosedError):
        provider.encrypt(plaintext, b"aad", bytearray(64))
    assert plaintext == bytearray(10)
    with pytest.raises(ObjectClosedError):
        provider.decrypt(value, b"", bytearray(8))


def test_in_memory_provider_refuses_an_unknown_algorithm() -> None:
    with pytest.raises(ValueError, match="not a supported AEAD algorithm"):
        InMemoryCryptoProvider.create(3)  # type: ignore[arg-type]


def test_in_memory_providers_have_independent_keys_and_budgets() -> None:
    with InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM) as first, InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM) as second:
        value = bytearray(first.get_value_buffer_length(1))
        first.encrypt(bytearray(b"x"), b"", value)
        assert (first.encryption_count, second.encryption_count) == (1, 0)
        with pytest.raises(AuthenticationTagMismatchError):
            second.decrypt(value, b"", bytearray(4))


def test_in_memory_provider_serves_concurrent_operations() -> None:
    with InMemoryCryptoProvider.create(AeadAlgorithm.CHACHA20_POLY1305) as provider, ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda i: provider_round_trip(provider, f"value {i}".encode(), str(i).encode()), range(200)))
    assert results == [f"value {i}".encode() for i in range(200)]
    assert provider.encryption_count == 200


# --- ManagedCryptoProviderFactory -------------------------------------------------------------


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_factory_mints_fresh_in_memory_keys_with_its_logger(algorithm: AeadAlgorithm) -> None:
    logger, handler = recording_logger()
    factory = ManagedCryptoProviderFactory(logger)
    with factory.create_ephemeral(algorithm) as first, factory.create_ephemeral(algorithm) as second:
        assert isinstance(first, InMemoryCryptoProvider)
        assert first.algorithm is second.algorithm is algorithm
        assert provider_round_trip(first, b"hello") == b"hello"
        value = bytearray(first.get_value_buffer_length(1))
        first.encrypt(bytearray(b"x"), b"", value)
        with pytest.raises(AuthenticationTagMismatchError):
            second.decrypt(value, b"", bytearray(4))
        assert first._current_session is not None
        assert first._current_session._logger is logger
    assert handler.records == []


def test_factory_opens_no_key_files_and_makes_no_native_ephemeral_keys() -> None:
    factory = ManagedCryptoProviderFactory()
    with pytest.raises(PlatformNotSupportedError, match="only the native library reads key files"):
        factory.open_key_file("com.example", "/keys/v1.key", AeadAlgorithm.AES_256_GCM)
    with pytest.raises(PlatformNotSupportedError, match="native library"):
        factory.create_native_ephemeral("com.example", AeadAlgorithm.AES_256_GCM)


# --- PipelineDataProtector --------------------------------------------------------------------

ID = "Pipeline:Secret"
VERSION = 3


ALGORITHMS = [AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305]


def pipeline(version: int = VERSION, *, dek: bytearray | None = None, budget: EncryptionBudget | None = None,
             algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM) -> PipelineDataProtector:
    if dek is None and budget is None:
        return PipelineDataProtector(TestFormatProvider(), version, algorithm)
    return PipelineDataProtector._with_dek(TestFormatProvider(), version, dek if dek is not None else bytearray(os.urandom(32)), algorithm, budget)


def reveal(protector: PipelineDataProtector, encrypted: str, secret_identifier: str) -> str:
    """Decrypts as a caller does: size the buffer, decrypt into it, then decode."""
    result = bytearray(protector.get_max_decrypted_length(encrypted))
    return result[: protector.decrypt(encrypted, secret_identifier, result)].decode()


@pytest.mark.parametrize("algorithm", ALGORITHMS)
@pytest.mark.parametrize("plaintext", ["hello", "héllo wörld ✓ 🔐", "", "é-秘密-" * 1500])
def test_pipeline_round_trips(plaintext: str, algorithm: AeadAlgorithm) -> None:
    with pipeline(algorithm=algorithm) as protector:
        assert protector.algorithm == algorithm
        formatted = protector.encrypt(plaintext, ID)
        assert reveal(protector, formatted, ID) == plaintext

        result = bytearray(protector.get_max_decrypted_length(formatted))
        assert bytes(result[: protector.decrypt(formatted, ID, result)]) == plaintext.encode()


@pytest.mark.parametrize("plaintext", ["hello", "héllo wörld ✓ 🔐", "", "é-秘密-" * 1500])
@pytest.mark.parametrize("kind", [bytes, bytearray, memoryview])
def test_pipeline_encrypts_a_utf8_buffer_as_it_does_the_str(plaintext: str, kind: Callable[[bytes], Buffer]) -> None:
    with pipeline() as protector:
        formatted = protector.encrypt(kind(plaintext.encode()), ID)
        assert reveal(protector, formatted, ID) == plaintext


def test_pipeline_encrypts_a_buffer_from_a_zeroed_copy_leaving_the_callers_buffer_as_it_was(monkeypatch: pytest.MonkeyPatch) -> None:
    plaintext = bytearray("pässwörd".encode())
    seen: list[WritableBuffer] = []
    original = AesGcmCryptoSession.try_encrypt

    def spy(session: AesGcmCryptoSession, source: WritableBuffer, result: WritableBuffer, *, aad: Buffer = b"") -> int | None:
        seen.append(source)
        return original(session, source, result, aad=aad)

    monkeypatch.setattr(AesGcmCryptoSession, "try_encrypt", spy)
    with pipeline() as protector:
        formatted = protector.encrypt(memoryview(plaintext), ID)

        assert plaintext == "pässwörd".encode()
        assert len(seen) == 1
        assert isinstance(seen[0], bytearray) and seen[0] is not plaintext
        assert seen[0] == bytearray(len(plaintext))  # the copy encrypted from, zeroed
        assert reveal(protector, formatted, ID) == "pässwörd"


def test_pipeline_encrypts_a_view_of_part_of_a_buffer_and_of_a_wider_format() -> None:
    with pipeline() as protector:
        assert reveal(protector, protector.encrypt(memoryview(b"xxsecretxx")[2:8], ID), ID) == "secret"
        wide = memoryview(bytearray(b"abcd")).cast("H")
        assert reveal(protector, protector.encrypt(wide, ID), ID) == "abcd"


@pytest.mark.parametrize("invalid", [bytes([0xFF]), bytes([0xC0, 0x80]), bytes([0xED, 0xA0, 0x80]), bytes([0xF4, 0x90, 0x80, 0x80]),
                                     b"ok" + bytes([0xE2, 0x82]), bytes([0x80]), bytes([0xF8, 0x88, 0x80, 0x80, 0x80])])
def test_pipeline_refuses_a_buffer_that_isnt_utf8_leaving_it_and_the_budget_untouched(invalid: bytes) -> None:
    budget = EncryptionBudget()
    with pipeline(budget=budget) as protector:
        buffer = bytearray(invalid)
        with pytest.raises(ValueError, match="UTF-8"):
            protector.encrypt(buffer, ID)
        assert buffer == invalid
        assert budget.count == 0


def test_pipeline_refuses_a_plaintext_that_is_neither_text_nor_a_buffer() -> None:
    with pipeline() as protector:
        for bad in [None, 42, ["a"]]:
            with pytest.raises(TypeError):
                protector.encrypt(bad, ID)  # type: ignore[arg-type]


def test_pipeline_logs_a_buffers_length_in_characters_as_a_strs(spans: InMemorySpanExporter) -> None:
    original = HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled
    HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = True
    try:
        with pipeline() as protector:
            protector.encrypt("héllo 🔐".encode(), ID)
            protector.encrypt("héllo 🔐", ID)
        lengths = [event.attributes[AttributeNames.PLAINTEXT_LENGTH] for span in finished(spans, SpanNames.DataProtection.PROTECTOR_ENCRYPT)
                   for event in span.events if event.attributes and AttributeNames.PLAINTEXT_LENGTH in event.attributes]
        assert lengths == [7, 7]
    finally:
        HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = original


def test_pipeline_refuses_an_empty_or_invalid_secret_identifier() -> None:
    with pipeline() as protector:
        formatted = protector.encrypt("hello", ID)
        for bad in ["", "Key\ud800"]:
            with pytest.raises(ValueError):
                protector.encrypt("hello", bad)
            with pytest.raises(ValueError):
                protector.decrypt(formatted, bad, bytearray(16))


@pytest.mark.parametrize("lookup", ["pipeline:secret", "PIPELINE:SECRET"])
def test_pipeline_secret_identifiers_ignore_ascii_case(lookup: str) -> None:
    with pipeline() as protector:
        assert reveal(protector, protector.encrypt("hello", ID), lookup) == "hello"


def test_pipeline_binds_each_value_to_its_identifier() -> None:
    long_id = ":".join(f"Section{i}" for i in range(60))
    with pipeline() as protector:
        admin = protector.encrypt("admin-secret", "ConnectionStrings:Admin")
        assert reveal(protector, admin, "ConnectionStrings:Admin") == "admin-secret"
        with pytest.raises(AuthenticationTagMismatchError):
            protector.decrypt(admin, "ConnectionStrings:Reporting", bytearray(32))

        value = protector.encrypt("hello", long_id)
        assert reveal(protector, value, long_id) == "hello"
        with pytest.raises(CryptographicError):
            protector.decrypt(value, long_id + "X", bytearray(16))


def test_pipeline_stamps_its_version_and_fresh_nonces() -> None:
    with pipeline(42) as protector:
        formatted = protector.encrypt("hello", ID)
        assert protector.key_version == 42
        assert formatted.startswith("enc::v42::")
        assert "hello" not in formatted
        assert protector.encrypt("hello", ID) != formatted


def test_pipeline_refuses_another_version_another_instance_and_malformed_input() -> None:
    with pipeline() as protector, pipeline() as other:
        formatted = protector.encrypt("hello", ID)
        with pytest.raises(KeyNotFoundError):
            protector.decrypt(formatted.replace(f"::v{VERSION}::", "::v99::"), ID, bytearray(16))
        with pytest.raises(CryptographicError):
            other.decrypt(formatted, ID, bytearray(16))
        with pytest.raises(EncryptedFormatError):
            protector.decrypt("not-a-valid-format", ID, bytearray(16))


def test_pipeline_with_sensitive_logging_enabled_still_round_trips(spans: InMemorySpanExporter) -> None:
    original = HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled
    HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = True
    try:
        with pipeline() as protector:
            assert reveal(protector, protector.encrypt("hello", ID), ID) == "hello"
        assert finished(spans, SpanNames.DataProtection.PROTECTOR_ENCRYPT)[0].events
    finally:
        HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = original


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_key_as_base64_is_a_read_only_view_of_one_buffer_holding_the_dek(algorithm: AeadAlgorithm) -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key), algorithm=algorithm) as protector:
        first = protector.get_key_as_base64()
        second = protector.get_key_as_base64()

        assert bytes(first) == base64.b64encode(key)
        assert first.readonly
        assert first.obj is second.obj

        formatted = protector.encrypt("hello", ID)
        with pipeline(dek=bytearray(base64.b64decode(bytes(first))), algorithm=algorithm) as reader:
            assert reveal(reader, formatted, ID) == "hello"


class RecordingStdin:
    """A process's standard input in memory, as both destinations: records what was written, the
    buffer it was handed, and whether it was flushed or drained; it can be made to fail or hang."""

    def __init__(self, fail_with: BaseException | None = None, hang: bool = False) -> None:
        self.data = bytearray()
        self.buffers: list[bytearray] = []
        self.flushed = False
        self.drained = False
        self.fail_with = fail_with
        self.hang = hang

    def write(self, data: bytearray, /) -> None:
        self.buffers.append(data)
        self.data += data

    def flush(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        self.flushed = True

    async def drain(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with
        if self.hang:
            await asyncio.Event().wait()
        self.drained = True


class ShortWritingStdin(RecordingStdin):
    """A raw pipe interrupted by a signal: takes at most ``chunk`` bytes a write, and says so."""

    def __init__(self, chunk: int) -> None:
        super().__init__()
        self.chunk = chunk

    def write(self, data: bytearray, /) -> int:  # type: ignore[override]
        taken = bytes(memoryview(data)[:self.chunk])
        self.data += taken
        return len(taken)


def test_pipeline_write_dek_continues_a_short_write_until_the_whole_key_is_written() -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key)) as protector:
        stdin = ShortWritingStdin(5)
        protector.write_dek(stdin)
    assert bytes(stdin.data) == base64.b64encode(key)


class QueuingTransport:
    """A transport that holds the caller's buffer by reference until the loop gets round to it - as
    an event loop other than asyncio's might - and reports what it still holds."""

    def __init__(self) -> None:
        self.queued: list[memoryview] = []
        self.sent = bytearray()

    def get_write_buffer_size(self) -> int:
        return sum(len(view) for view in self.queued)

    def is_closing(self) -> bool:
        return False

    def send_later(self) -> None:
        for view in self.queued:
            self.sent += view
        self.queued.clear()


class QueuingStdin:
    def __init__(self) -> None:
        self.transport = QueuingTransport()

    def write(self, data: bytearray, /) -> None:
        self.transport.queued.append(memoryview(data))
        asyncio.get_running_loop().call_later(0.05, self.transport.send_later)

    async def drain(self) -> None:
        # Below the high-water mark: returns at once, as asyncio's drain does for 44 bytes.
        pass


def test_pipeline_write_dek_async_waits_for_the_transport_before_zeroing() -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key)) as protector:
        stdin = QueuingStdin()
        asyncio.run(protector.write_dek_async(stdin))
    assert bytes(stdin.transport.sent) == base64.b64encode(key)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_write_dek_writes_the_base64_dek_as_ascii_without_a_line_ending_from_a_buffer_it_zeroes(algorithm: AeadAlgorithm) -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key), algorithm=algorithm) as protector:
        stdin = RecordingStdin()

        protector.write_dek(stdin)

        assert bytes(stdin.data) == base64.b64encode(key)
        assert len(stdin.data) == 44
        assert stdin.flushed
        # Handed a bytearray - never a str or bytes - and zeroed once the flush returned; not the
        # buffer get_key_as_base64 returns, which stays as it was.
        assert len(stdin.buffers) == 1
        assert type(stdin.buffers[0]) is bytearray
        assert stdin.buffers[0] == bytearray(44)
        assert protector._base64_buffer is None
        assert bytes(protector.get_key_as_base64()) == base64.b64encode(key)


def test_pipeline_write_dek_to_a_file_like_object_leaves_it_open() -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key)) as protector, io.BytesIO() as stdin:
        protector.write_dek(stdin)

        assert not stdin.closed
        assert stdin.getvalue() == base64.b64encode(key)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_write_dek_async_writes_and_drains_from_a_buffer_it_zeroes(algorithm: AeadAlgorithm) -> None:
    key = os.urandom(32)
    with pipeline(dek=bytearray(key), algorithm=algorithm) as protector:
        stdin = RecordingStdin()

        asyncio.run(protector.write_dek_async(stdin))

        assert bytes(stdin.data) == base64.b64encode(key)
        assert stdin.drained
        assert not stdin.flushed
        assert stdin.buffers[0] == bytearray(44)


def test_pipeline_write_dek_reaches_a_real_process_from_popen_and_from_asyncio(tmp_path: Path) -> None:
    key = os.urandom(32)
    # Copies its standard input to a file, as hkdfguard wrap --dek-stdin reads it.
    copy = ["-I", "-c", "import shutil, sys; shutil.copyfileobj(sys.stdin.buffer, open(sys.argv[1], 'wb'))"]
    with pipeline(dek=bytearray(key)) as protector:
        with subprocess.Popen([sys.executable, *copy, str(tmp_path / "popen.dek")], stdin=subprocess.PIPE, bufsize=0) as process:
            assert process.stdin is not None
            protector.write_dek(process.stdin)
            process.stdin.close()

        async def wrap() -> int:
            process = await asyncio.create_subprocess_exec(sys.executable, *copy, str(tmp_path / "asyncio.dek"), stdin=asyncio.subprocess.PIPE)
            assert process.stdin is not None
            await protector.write_dek_async(process.stdin)
            process.stdin.close()
            return await process.wait()

        assert asyncio.run(wrap()) == 0

    assert (tmp_path / "popen.dek").read_bytes() == base64.b64encode(key)
    assert (tmp_path / "asyncio.dek").read_bytes() == base64.b64encode(key)


def test_pipeline_write_dek_zeroes_its_buffer_when_the_write_fails_or_is_cancelled() -> None:
    with pipeline() as protector:
        failing = RecordingStdin(fail_with=BrokenPipeError("closed"))
        with pytest.raises(BrokenPipeError):
            protector.write_dek(failing)
        with pytest.raises(BrokenPipeError):
            asyncio.run(protector.write_dek_async(failing))
        assert all(buffer == bytearray(44) for buffer in failing.buffers)

        hanging = RecordingStdin(hang=True)

        async def cancel() -> None:
            task = asyncio.ensure_future(protector.write_dek_async(hanging))
            await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(cancel())
        assert len(hanging.buffers) == 1
        assert hanging.buffers[0] == bytearray(44)
        assert not hanging.drained


def test_pipeline_write_dek_refuses_no_stream_and_a_closed_protector() -> None:
    protector = pipeline()
    with pytest.raises(TypeError):
        protector.write_dek(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        asyncio.run(protector.write_dek_async(None))  # type: ignore[arg-type]

    protector.close()

    stdin = RecordingStdin()
    with pytest.raises(ObjectClosedError):
        protector.write_dek(stdin)
    with pytest.raises(ObjectClosedError):
        asyncio.run(protector.write_dek_async(stdin))
    assert stdin.data == b""
    assert not stdin.flushed and not stdin.drained


@pytest.mark.parametrize("length", range(1, 7))
def test_pipeline_base64_encoding_matches_the_standard_codec_for_every_padding(length: int) -> None:
    from hkdfguard.cryptoprovider.managed._pipeline import _base64_into

    data = os.urandom(length)
    assert _base64_into(bytearray(data)) == base64.b64encode(data)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_counts_against_the_keys_budget(algorithm: AeadAlgorithm) -> None:
    with pipeline(budget=EncryptionBudget(1, 2), algorithm=algorithm) as protector:
        formatted = protector.encrypt("one", ID)
        protector.encrypt("two", ID)
        assert protector.encryption_count == 2
        with pytest.raises(CryptographicError):
            protector.encrypt("three", ID)
        assert reveal(protector, formatted, ID) == "one"


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_close_zeroes_the_dek_the_session_key_and_the_base64_and_refuses_later_use(algorithm: AeadAlgorithm) -> None:
    key = bytearray(os.urandom(32))
    protector = pipeline(dek=key, algorithm=algorithm)
    protector.get_key_as_base64()
    base64_buffer = protector._base64_buffer
    session_key = protector._session_key
    assert protector._key_buffer is key
    assert session_key is not None and session_key != bytearray(32)
    formatted = protector.encrypt("hello", ID)

    protector.close()
    protector.close()

    assert key == bytearray(32)
    assert session_key == bytearray(32)
    assert base64_buffer == bytearray(44)
    assert protector._session_key is None
    with pytest.raises(ObjectClosedError):
        protector.encrypt("hello", ID)
    with pytest.raises(ObjectClosedError):
        protector.decrypt(formatted, ID, bytearray(16))
    with pytest.raises(ObjectClosedError):
        protector.get_key_as_base64()


def test_budget_refuses_a_forked_child(monkeypatch: pytest.MonkeyPatch) -> None:
    budget = EncryptionBudget()
    pid = os.getpid()
    monkeypatch.setattr(os, "getpid", lambda: pid + 1)
    with pytest.raises(RuntimeError, match=f"made in process {pid}, and this is {pid + 1}, a fork of it"):
        budget.consume()
    monkeypatch.undo()
    assert budget.count == 0
    budget.consume()


@pytest.mark.parametrize(("version", "error"), [(2**31, ValueError), (-(2**31) - 1, ValueError), ("1", TypeError), (1.0, TypeError), (None, TypeError),
                                                (True, TypeError)])
def test_pipeline_refuses_a_key_version_no_host_could_read_and_zeroes_the_dek(version: object, error: type[Exception]) -> None:
    with pytest.raises(error, match="key_version must be"):
        PipelineDataProtector(TestFormatProvider(), version)  # type: ignore[arg-type]
    dek = bytearray(os.urandom(32))
    with pytest.raises(error, match="key_version must be"):
        PipelineDataProtector._with_dek(TestFormatProvider(), version, dek)  # type: ignore[arg-type]
    assert dek == bytearray(32)


def test_pipeline_refuses_text_with_an_unpaired_surrogate_without_quoting_it() -> None:
    with pipeline() as protector:
        with pytest.raises(ValueError, match="unpaired surrogate") as raised:
            protector.encrypt("pass\ud800word", ID)
        assert "pass" not in str(raised.value)
        assert protector.encryption_count == 0


def test_pipeline_requires_a_format_provider() -> None:
    with pytest.raises(TypeError):
        PipelineDataProtector(None, VERSION)  # type: ignore[arg-type]


def test_pipeline_has_no_public_way_to_take_a_dek() -> None:
    # The constructor takes the format provider, the version and the algorithm - nothing else.
    parameters = list(inspect.signature(PipelineDataProtector).parameters)
    assert parameters == ["format_provider", "key_version", "algorithm"]
    with pytest.raises(TypeError):
        PipelineDataProtector(TestFormatProvider(), VERSION, AeadAlgorithm.AES_256_GCM, bytearray(32))  # type: ignore[call-arg]
    for keyword in ["dek", "key", "_key", "_dek", "budget", "_budget"]:
        with pytest.raises(TypeError):
            PipelineDataProtector(TestFormatProvider(), VERSION, **{keyword: bytearray(os.urandom(32))})  # type: ignore[arg-type]

    # No other public member takes one either: every public callable's parameters are known, and
    # none is a key. (Its private _with_dek is for this repository's tests and corpus.)
    allowed = {"self", "format_provider", "key_version", "algorithm", "plaintext", "secret_identifier", "encrypted", "result",
               "destination", "exc_type", "exc_value", "traceback", "exc", "tb", "args", "kwargs"}
    for name, member in inspect.getmembers(PipelineDataProtector):
        if name.startswith("_") and name not in {"__init__", "__new__", "__enter__", "__exit__"}:
            continue
        if callable(member):
            try:
                signature = inspect.signature(member)
            except (TypeError, ValueError):
                continue
            unexpected = set(signature.parameters) - allowed
            assert not unexpected, f"{name} takes {unexpected}"
        else:
            assert isinstance(member, property), f"{name} is a public attribute that could hold a DEK"
            assert member.fset is None, f"{name} is settable"


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_protectors_never_share_a_dek(algorithm: AeadAlgorithm) -> None:
    with pipeline(algorithm=algorithm) as first, pipeline(algorithm=algorithm) as second:
        assert bytes(first.get_key_as_base64()) != bytes(second.get_key_as_base64())
        with pytest.raises(AuthenticationTagMismatchError):
            second.decrypt(first.encrypt("hello", ID), ID, bytearray(16))


def test_pipeline_defaults_to_aes_256_gcm_and_refuses_an_unknown_algorithm() -> None:
    with PipelineDataProtector(TestFormatProvider(), VERSION) as protector:
        assert protector.algorithm == AeadAlgorithm.AES_256_GCM
    for bad in [0, 1, 99, "AES_256_GCM", None]:
        with pytest.raises(ValueError, match="not a supported AEAD algorithm"):
            PipelineDataProtector(TestFormatProvider(), VERSION, bad)  # type: ignore[arg-type]
    dek = bytearray(os.urandom(32))
    with pytest.raises(ValueError, match="not a supported AEAD algorithm"):
        PipelineDataProtector._with_dek(TestFormatProvider(), VERSION, dek, 99)  # type: ignore[arg-type]
    assert dek == bytearray(32)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_pipeline_delivers_the_dek_never_k_chacha_and_a_ring_over_that_dek_reads_its_values(algorithm: AeadAlgorithm) -> None:
    dek = os.urandom(32)
    # K_chacha, derived independently of the protector.
    k_chacha = bytearray(32)
    derive_chacha20_poly1305_key(dek, k_chacha)
    assert bytes(k_chacha) != dek

    with pipeline(dek=bytearray(dek), algorithm=algorithm) as protector:
        stdin = io.BytesIO()
        protector.write_dek(stdin)
        delivered = base64.b64decode(stdin.getvalue())
        assert delivered == dek
        assert base64.b64decode(bytes(protector.get_key_as_base64())) == dek
        assert delivered != bytes(k_chacha)
        # The session is keyed as the host keys it: the DEK under AES-256-GCM, K_chacha under ChaCha20-Poly1305.
        assert protector._session_key == (k_chacha if algorithm == AeadAlgorithm.CHACHA20_POLY1305 else bytearray(dek))

        formatted = protector.encrypt("hello", ID)

    # A host's provider over the delivered DEK, with the same algorithm, reads the value...
    value = TestFormatProvider().parse(formatted)
    aad = ProtectedConfigurationPurpose.aad_for(ID)
    with InMemoryCryptoProvider._from_dek(algorithm, bytearray(delivered)) as host:
        result = bytearray(host.get_max_plaintext_length(len(value.value)))
        assert result[: host.decrypt(value.value, aad, result)] == b"hello"
    # ... and one registered with the other algorithm can't.
    other = next(a for a in ALGORITHMS if a != algorithm)
    with InMemoryCryptoProvider._from_dek(other, bytearray(delivered)) as wrong, pytest.raises(AuthenticationTagMismatchError):
        wrong.decrypt(value.value, aad, bytearray(16))


def test_base64_into_matches_the_standard_encoding_for_every_padding_case() -> None:
    from hkdfguard.cryptoprovider.managed._pipeline import _base64_into

    for length in range(0, 70):
        data = os.urandom(length)
        assert bytes(_base64_into(bytearray(data))) == base64.b64encode(data)


def test_encrypt_refuses_overlapping_plaintext_and_result_without_spending_the_budget() -> None:
    budget = EncryptionBudget()
    cipher = AesGcmCryptoSession(bytearray(os.urandom(32)), budget)
    message = b"0123456789abcdefXYZ"
    shared = bytearray(message + bytes(28))

    with pytest.raises(ValueError, match="must not overlap"):
        cipher.encrypt(memoryview(shared)[: len(message)], shared)

    assert shared[: len(message)] == bytes(len(message))  # the plaintext is zeroed on failure, as promised
    assert budget.count == 0


def test_encrypt_accepts_adjacent_views_of_one_buffer() -> None:
    cipher = AesGcmCryptoSession(bytearray(os.urandom(32)))
    shared = bytearray(b"secret" + bytes(34))
    view = memoryview(shared)

    written = cipher.encrypt(view[:6], view[6:])

    plaintext = bytearray(6)
    assert cipher.decrypt(view[6 : 6 + written], plaintext) == 6
    assert plaintext == b"secret"


# --- Random keys and decrypt failures -------------------------------------------------------------


def test_a_random_key_is_written_straight_into_its_buffer(monkeypatch: pytest.MonkeyPatch) -> None:
    from hkdfguard.cryptoprovider.managed import _random

    if sys.platform != "win32":
        # The device is read into the buffer: os.urandom, and its immutable bytes, is never called.
        def no_urandom(_: int) -> bytes:
            raise AssertionError("os.urandom was called")

        monkeypatch.setattr(os, "urandom", no_urandom)
    first, second = _random.random_key(32), _random.random_key(32)
    assert type(first) is bytearray and len(first) == len(second) == 32
    assert first != second
    assert _random.random_key(0) == bytearray()


@pytest.mark.skipif(sys.platform == "win32", reason="the /dev/urandom path")
def test_without_dev_urandom_a_random_key_still_comes_from_os_urandom(monkeypatch: pytest.MonkeyPatch) -> None:
    from hkdfguard.cryptoprovider.managed import _random

    def no_device(path: str, *_: object) -> int:
        raise FileNotFoundError(path)

    monkeypatch.setattr(os, "open", no_device)
    key = _random.random_key(32)
    assert len(key) == 32 and any(key)


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm), ids=lambda a: a.name)
def test_a_decrypt_that_fails_other_than_by_its_tag_still_zeroes_the_result(algorithm: AeadAlgorithm) -> None:
    from hkdfguard.cryptoprovider.managed._session import create_session

    session = create_session(algorithm, bytearray(range(1, 33)))

    class Failing:
        def decrypt_into(self, nonce: Buffer, data: Buffer, aad: Buffer, output: memoryview) -> None:
            output[:] = b"\x55" * len(output)  # plaintext written before the failure
            raise MemoryError("out of memory")

    session._aes = Failing()  # type: ignore[assignment]
    result = bytearray(16)
    with pytest.raises(MemoryError):
        session.decrypt(bytes(12 + 16 + 16), result)
    assert result == bytearray(16)


def test_pipeline_failures_are_traced_without_the_secret_identifier(spans: InMemorySpanExporter, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(name: str) -> bytes:
        raise ValueError(f"{name!r} is refused")

    with pipeline() as protector:
        monkeypatch.setattr("hkdfguard.cryptoprovider.managed._pipeline.ProtectedConfigurationPurpose.aad_for", refuse)
        with pytest.raises(ValueError, match="Orders:Db"):
            protector.encrypt("x", "Orders:Db")
        with pytest.raises(ValueError, match="Orders:Db"):
            protector.decrypt("enc::v1::AAAA", "Orders:Db", bytearray(8))

    for name in (SpanNames.DataProtection.PROTECTOR_ENCRYPT, SpanNames.DataProtection.PROTECTOR_DECRYPT):
        (span,) = finished(spans, name)
        assert span.status.description == "'[redacted]' is refused"
        assert "Orders:Db" not in span.to_json()
