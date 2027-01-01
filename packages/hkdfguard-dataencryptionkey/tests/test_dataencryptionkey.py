from __future__ import annotations

import base64
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Buffer, Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from hkdfguard import abstractions
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    AuthenticationTagMismatchError,
    CryptographicError,
    CryptoProvider,
    CryptoProviderFactory,
    EncryptedFormatError,
    EncryptedFormatProvider,
    EncryptionLimitReachedError,
    EphemeralKeyStorage,
    KeyNotFoundError,
    KeyTrackingValue,
    ObjectClosedError,
    PlatformNotSupportedError,
    ProtectedCacheBase,
    ProtectedConfigurationPurpose,
    WritableBuffer,
)
from hkdfguard.cryptoprovider.managed import EncryptionBudget, InMemoryCryptoProvider, ManagedCryptoProviderFactory, PipelineDataProtector
from hkdfguard.dataencryptionkey import Base64ConversionUtility, DataEncryptionKey, DefaultFormatProvider, KeyRing, KeyRingBuilder
from hkdfguard.diagnostics import AttributeNames, HkdfGuardEventId, HkdfGuardLog, HkdfGuardTelemetry, SpanNames
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

SERVICE = "com.example.test"

# --- Helpers ----------------------------------------------------------------------------------


def new_key(algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM) -> DataEncryptionKey:
    return DataEncryptionKey(InMemoryCryptoProvider.create(algorithm))


def a_value(plaintext_length: int = 3) -> bytes:
    return base64.b64encode(os.urandom(plaintext_length + AeadValue.OVERHEAD))


class RecordingFactory(CryptoProviderFactory):
    """Managed keys for everything - key files and native ephemeral keys too, standing in for the
    native library - recording every call and every provider made. ``limit`` caps each ephemeral
    key's encryption budget."""

    def __init__(self, limit: int | None = None) -> None:
        self.limit = limit
        self.key_files: list[tuple[str, str, AeadAlgorithm]] = []
        self.native_ephemeral: list[tuple[str, AeadAlgorithm]] = []
        self.ephemeral: list[AeadAlgorithm] = []
        self.providers: list[CryptoProvider] = []

    def _made(self, algorithm: AeadAlgorithm, limit: int | None = None) -> CryptoProvider:
        budget = EncryptionBudget(1, limit) if limit is not None else None
        provider = InMemoryCryptoProvider(algorithm, bytearray(os.urandom(32)), budget)
        self.providers.append(provider)
        return provider

    def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        self.key_files.append((service_name, key_file_path, algorithm))
        return self._made(algorithm)

    def create_native_ephemeral(self, service_name: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        self.native_ephemeral.append((service_name, algorithm))
        return self._made(algorithm, self.limit)

    def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
        self.ephemeral.append(algorithm)
        return self._made(algorithm, self.limit)


class RecordingFormatProvider(EncryptedFormatProvider):
    def __init__(self) -> None:
        self.inner = DefaultFormatProvider()
        self.format_called = self.parse_called = False

    def format(self, key_version: int, value: Buffer) -> str:
        self.format_called = True
        return self.inner.format(key_version, value)

    def parse(self, encrypted: str) -> KeyTrackingValue:
        self.parse_called = True
        return self.inner.parse(encrypted)

    def get_max_decrypted_length(self, encrypted: str) -> int:
        return self.inner.get_max_decrypted_length(encrypted)


class TrackingKey(abstractions.DataEncryptionKey):
    def __init__(self, throw_on_close: bool = False, algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM) -> None:
        self.closed = False
        self.throw_on_close = throw_on_close
        self._algorithm = algorithm

    @property
    def algorithm(self) -> AeadAlgorithm:
        return self._algorithm

    def encrypt(self, plaintext: WritableBuffer, *, aad: Buffer = b"") -> bytes:
        return b""

    def encrypt_into(self, plaintext: WritableBuffer, value: WritableBuffer, *, aad: Buffer = b"") -> int:
        return 0

    def get_value_buffer_length(self, plaintext_length: int) -> int:
        return AeadValue.get_length(plaintext_length)

    def decrypt(self, value: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        return 0

    def close(self) -> None:
        self.closed = True
        if self.throw_on_close:
            raise RuntimeError("close failed")


class RecordingHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def with_event_id(self, event_id: int) -> list[logging.LogRecord]:
        return [r for r in list(self.records) if getattr(r, HkdfGuardLog.EVENT_ID_KEY, None) == event_id]


def recording_logger() -> tuple[logging.Logger, RecordingHandler]:
    logger = logging.Logger(f"recording-{id(object())}", logging.DEBUG)
    handler = RecordingHandler()
    logger.addHandler(handler)
    return logger, handler


@pytest.fixture
def sensitive() -> Iterator[None]:
    original = HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled
    HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = True
    yield
    HkdfGuardTelemetry.DATA_PROTECTION.sensitive_logging_enabled = original


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    HkdfGuardTelemetry.set_tracer_provider(provider)
    yield exporter
    HkdfGuardTelemetry.set_tracer_provider(None)


def builder(factory: CryptoProviderFactory | None = None) -> KeyRingBuilder:
    return KeyRingBuilder().with_crypto_provider_factory(factory or ManagedCryptoProviderFactory())


def ring_with_one_key(format_provider: EncryptedFormatProvider | None = None) -> KeyRing:
    ring = KeyRing(format_provider or DefaultFormatProvider())
    ring.add(1, new_key())
    return ring


def reveal(protector: abstractions.DataProtector, encrypted: str) -> str:
    """Decrypts as an application does: size the buffer, decrypt into it, then decode."""
    result = bytearray(protector.get_max_decrypted_length(encrypted))
    return result[: protector.decrypt(encrypted, result)].decode()


def version_of(formatted: str) -> int:
    return int(formatted.split("::")[1].removeprefix("v"))


# --- Base64ConversionUtility ------------------------------------------------------------------


@pytest.mark.parametrize(("text", "valid"), [("AAAA", True), ("AAA=", True), ("AA==", True), ("", True), ("not valid base64!!!", False),
                                              ("AAA", False), ("A===", False), ("AA=A", False), ("=AAA", False), ("AAAA\n", False)])
def test_base64_validation_is_strict(text: str, valid: bool) -> None:
    assert Base64ConversionUtility.is_base64(text) is valid


def test_base64_lengths_and_round_trips() -> None:
    assert [Base64ConversionUtility.get_binary_length(t) for t in ("", "QQ==", "QUI=", "QUJD")] == [0, 1, 2, 3]
    assert [Base64ConversionUtility.get_base64_length(bytes(n)) for n in range(5)] == [0, 4, 4, 4, 8]
    with pytest.raises(EncryptedFormatError):
        Base64ConversionUtility.get_binary_length("AAA")

    text = Base64ConversionUtility.to_base64_string(b"hello world")
    destination = bytearray(Base64ConversionUtility.get_binary_length(text))
    assert Base64ConversionUtility.from_base64(text, destination) == 11 and destination == b"hello world"
    assert Base64ConversionUtility.is_base64(b"AAAA") and not Base64ConversionUtility.is_base64(b"\xc3\xa9AA")
    for bad, size in (("not valid base64!!!", 16), ("QUJD", 1), ("QUJ", 16)):
        with pytest.raises(EncryptedFormatError):
            Base64ConversionUtility.from_base64(bad, bytearray(size))


# --- DefaultFormatProvider --------------------------------------------------------------------

PROVIDER = DefaultFormatProvider()
VALUE = a_value()  # 31 bytes sealed: a value ending "=="


def test_the_wire_format_copies_the_value_and_matches_every_other_port() -> None:
    assert PROVIDER.format(1, VALUE) == "enc::v1::" + VALUE.decode()
    assert PROVIDER.format(1, bytearray(VALUE)) == PROVIDER.format(1, memoryview(VALUE)) == "enc::v1::" + VALUE.decode()
    parsed = PROVIDER.parse("enc::v7::" + VALUE.decode())
    assert (parsed.key_version, parsed.value) == (7, VALUE)
    assert PROVIDER.parse(PROVIDER.format(-5, VALUE)).key_version == -5


def test_format_parse_and_max_length_work_with_sensitive_logging(sensitive: None) -> None:
    formatted = PROVIDER.format(2, VALUE)
    assert PROVIDER.parse(formatted).value == VALUE
    assert PROVIDER.get_max_decrypted_length(formatted) == AeadValue.get_max_plaintext_length(len(VALUE)) == 5


def test_the_max_decrypted_length_is_the_value_forms_bound() -> None:
    for n in (0, 1, 2, 3, 100):
        value = a_value(n)
        bound = PROVIDER.get_max_decrypted_length(PROVIDER.format(1, value))
        assert n <= bound <= n + 2


def test_format_refuses_a_value_that_is_not_ascii() -> None:
    with pytest.raises(ValueError):
        PROVIDER.format(1, "é".encode() * 20)


_V = VALUE.decode()


@pytest.mark.parametrize("text", ["", "no-delimiters-at-all", "enc::onlyonepart", f"wrong::v1::{_V}", f"enc::1::{_V}", f"enc::vNotANumber::{_V}",
                                  "enc::v1::not-valid-base64!!!", f"enc::v+1::{_V}", f"enc::v 1::{_V}", f"enc::v1 ::{_V}", f"enc::v~1::{_V}",
                                  f"enc::v::{_V}", f"enc::v-::{_V}", f"enc::v١::{_V}", f"enc::v1_0::{_V}", f"enc::v99999999999::{_V}",
                                  f"enc::v007::{_V}", f"enc::v00::{_V}", f"enc::v-0::{_V}", f"enc::v-01::{_V}",
                                  f"enc::v1::{_V}    ", f"enc::v1::{_V[:8]} {_V[9:]}", f"enc::v1::{_V}\t", f"enc::v1::{_V}\r\n", f"enc::v1:: {_V}",
                                  "enc::v1::AQID", "enc::v1::" + _V.rstrip("="), "enc::v1::" + _V.replace("+", "-").replace("/", "_") + "-",
                                  "enc::v1::" + _V[:-3] + "B==", f"enc::v1::enc::v1::{_V}"])
def test_anything_but_the_canonical_form_and_a_canonical_value_is_malformed(text: str) -> None:
    with pytest.raises(EncryptedFormatError):
        PROVIDER.parse(text)
    with pytest.raises(EncryptedFormatError):
        PROVIDER.get_max_decrypted_length(text)


@pytest.mark.parametrize("digits", ["1" * 12, "-" + "1" * 11, "1" * 5000], ids=["12", "minus-11", "5000"])
def test_a_version_too_long_for_any_key_is_malformed_even_under_a_raised_limit(digits: str) -> None:
    # Past 4,300 digits int() raises a ValueError of its own: the length is refused first.
    roomy = DefaultFormatProvider(100_000)
    text = f"enc::v{digits}::{_V}"
    with pytest.raises(EncryptedFormatError):
        roomy.parse(text)
    with pytest.raises(EncryptedFormatError):
        roomy.get_max_decrypted_length(text)
    assert roomy.parse(f"enc::v-2147483648::{_V}").key_version == -2147483648


def test_a_value_with_nonzero_trailing_bits_is_not_canonical() -> None:
    # "x=" carries two unused bits and "==" four: any of them set is another spelling of the same bytes.
    value = base64.b64encode(bytes(29)).decode()  # ends "AA="
    assert PROVIDER.parse("enc::v1::" + value).value == value.encode()
    with pytest.raises(EncryptedFormatError, match="canonical"):
        PROVIDER.parse("enc::v1::" + value[:-2] + "B=")


def test_the_length_limit_applies_to_format_and_parse() -> None:
    assert DefaultFormatProvider.DEFAULT_MAX_ENCRYPTED_LENGTH == 4096 == PROVIDER.max_encrypted_length
    # "enc::v1234::" is 12 characters, leaving 4084 for the value - which holds 3063 sealed bytes.
    exact = base64.b64encode(os.urandom(3063))
    formatted = PROVIDER.format(1234, exact)
    assert len(formatted) == 4096 and PROVIDER.parse(formatted).value == exact
    with pytest.raises(ValueError, match="4096"):
        PROVIDER.format(1234, base64.b64encode(os.urandom(3064)))
    with pytest.raises(EncryptedFormatError):
        PROVIDER.parse("enc::v1234::" + "A" * 4088)

    small = DefaultFormatProvider(64)
    with pytest.raises(ValueError):
        small.format(1, base64.b64encode(bytes(42)))
    assert small.parse(small.format(1, base64.b64encode(bytes(39)))).value == base64.b64encode(bytes(39))
    for bad in (0, -1):
        with pytest.raises(ValueError):
            DefaultFormatProvider(bad)


# --- DataEncryptionKey ------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_a_key_round_trips_in_the_value_form_with_and_without_aad_and_sizes_exactly(algorithm: AeadAlgorithm) -> None:
    with new_key(algorithm) as key:
        assert key.algorithm is algorithm
        value = key.encrypt(bytearray(b"top secret"))
        assert len(value) == AeadValue.get_length(10) == key.get_value_buffer_length(10)
        assert AeadValue.is_canonical(value)
        result = bytearray(AeadValue.get_max_plaintext_length(len(value)))
        assert key.decrypt(value, result) == 10 and result[:10] == b"top secret"

        value = key.encrypt(bytearray(b"top secret"), aad=b"context-a")
        with pytest.raises(AuthenticationTagMismatchError):
            key.decrypt(value, bytearray(16), aad=b"context-b")


def test_a_key_encrypts_into_a_callers_buffer_and_zeroes_the_plaintext(sensitive: None) -> None:
    with new_key() as key:
        plaintext = bytearray(b"top secret")
        value = bytearray(key.get_value_buffer_length(10) + 5)
        written = key.encrypt_into(plaintext, value, aad=b"aad")
        assert written == AeadValue.get_length(10)
        assert plaintext == bytearray(10)
        result = bytearray(16)
        assert key.decrypt(value[:written], result, aad=b"aad") == 10


def test_a_keys_spans_carry_its_algorithm_by_its_dotnet_name(spans: InMemorySpanExporter) -> None:
    for algorithm in AeadAlgorithm:
        with new_key(algorithm) as key:
            key.decrypt(key.encrypt(bytearray(b"x")), bytearray(4))
    names = [(s.name, s.attributes[AttributeNames.ALGORITHM]) for s in spans.get_finished_spans()  # type: ignore[index]
             if s.name in (SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT, SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT)]
    assert names == [(SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT, "Aes256Gcm"), (SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT, "Aes256Gcm"),
                     (SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT, "ChaCha20Poly1305"),
                     (SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT, "ChaCha20Poly1305")]


def test_closing_a_key_closes_its_provider_once_and_encrypt_still_zeroes() -> None:
    key = new_key()
    key.close()
    key.close()
    plaintext = bytearray(b"top secret")
    with pytest.raises(ObjectClosedError):
        key.encrypt(plaintext)
    assert plaintext == bytearray(10)


class OverAllocating(CryptoProvider):
    """Asks for working room past the value, as the native provider does for its NUL."""

    def __init__(self, failure: BaseException | None = None) -> None:
        self.failure = failure

    @property
    def algorithm(self) -> AeadAlgorithm:
        return AeadAlgorithm.CHACHA20_POLY1305

    def encrypt(self, plaintext: WritableBuffer, aad: Buffer, value: WritableBuffer) -> int:
        data = bytes(plaintext)
        if self.failure is not None:
            raise self.failure
        memoryview(value)[: len(data)] = data
        return len(data)

    def decrypt(self, value: Buffer, aad: Buffer, result: WritableBuffer) -> int:
        raise NotImplementedError

    def get_value_buffer_length(self, plaintext_length: int) -> int:
        return plaintext_length + 10

    def get_max_plaintext_length(self, value_length: int) -> int:
        return value_length

    def close(self) -> None:
        pass


def test_an_over_allocating_provider_is_trimmed() -> None:
    assert DataEncryptionKey(OverAllocating()).encrypt(bytearray(b"abc")) == b"abc"


def test_a_refused_encrypt_tells_the_key_and_still_raises_and_zeroes_whatever_the_callback_does() -> None:
    reasons: list[EncryptionLimitReachedError] = []
    limit = EncryptionLimitReachedError("over the limit")
    key = DataEncryptionKey(OverAllocating(limit))

    def broken(reason: EncryptionLimitReachedError) -> None:
        reasons.append(reason)
        raise RuntimeError("the ring's callback failed")

    key._encryption_limit_reached = broken
    plaintext = bytearray(b"secret")
    with pytest.raises(EncryptionLimitReachedError) as raised:
        key.encrypt(plaintext)
    assert raised.value is limit and reasons == [limit]
    assert plaintext == bytearray(6)

    other = DataEncryptionKey(OverAllocating(CryptographicError("suspended")))
    other._encryption_limit_reached = reasons.append
    with pytest.raises(CryptographicError):
        other.encrypt(bytearray(b"x"))
    assert reasons == [limit]  # only the limit is reported


# --- KeyRing ----------------------------------------------------------------------------------


def test_an_empty_ring_has_no_current_key() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        with pytest.raises(RuntimeError):
            _ = ring.current_version
        with pytest.raises(RuntimeError):
            ring.get_current()
        with pytest.raises(RuntimeError):
            ring.create_protector("purpose").encrypt("hello")


def test_the_highest_version_added_is_current_whatever_the_order(sensitive: None) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        key = new_key()
        ring.add(1, new_key())
        ring.add(5, key)
        ring.add(3, new_key())
        assert ring.current_version == 5
        assert ring.get_current() == (5, key)
        assert ring.get(5) is key and ring.find(5) is key and ring.find(999) is None
        with pytest.raises(KeyNotFoundError):
            ring.get(999)


def test_a_rejected_add_leaves_ownership_with_the_caller() -> None:
    ring = ring_with_one_key()
    rejected = new_key()
    with pytest.raises(ValueError, match="already registered"):
        ring.add(1, rejected)
    ring.close()

    assert len(rejected.encrypt(bytearray(b"value"))) > 0
    rejected.close()
    with pytest.raises(ObjectClosedError):
        ring.add(2, TrackingKey())


def test_close_closes_every_closable_key_and_keeps_going_past_a_failure() -> None:
    ring = KeyRing(DefaultFormatProvider())
    real, failing, after = new_key(), TrackingKey(throw_on_close=True), TrackingKey()
    ring.add(1, real)
    ring.add(2, failing)
    ring.add(3, after)

    ring.close()
    ring.close()

    assert failing.closed and after.closed
    with pytest.raises(ObjectClosedError):
        real.encrypt(bytearray(b"value"))


@pytest.mark.parametrize("version", [-(2**31), -1, 0, 2**31 - 1])
def test_any_int_version_becomes_current_and_round_trips(version: int) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(version, new_key())
        assert ring.current_version == version
        protector = ring.create_protector("range")
        assert reveal(protector, protector.encrypt("value")) == "value"


# --- Data protectors --------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["HkdfGuard.Cache:", "HkdfGuard.Cache:SECRET", "", "purpose\ud800", "purpose\udc00tail"])
def test_create_protector_refuses_reserved_empty_and_invalid_names(name: str) -> None:
    with KeyRing(DefaultFormatProvider()) as ring, pytest.raises(ValueError):
        ring.create_protector(name)


@pytest.mark.parametrize("name", ["hkdfguard.cache:secret", "MyApp.Cache:secret", "HkdfGuard.EncryptedConfiguration:ConnectionStrings:Admin"])
def test_create_protector_accepts_every_other_name(name: str) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        assert ring.create_protector(name) is not None


def test_no_protector_can_share_a_cache_entrys_aad() -> None:
    assert ProtectedCacheBase.aad_for("secret") == b"HkdfGuard.Cache:SECRET"
    with KeyRing(DefaultFormatProvider()) as ring, pytest.raises(ValueError, match="reserved"):
        ring.create_protector("HkdfGuard.Cache:SECRET")


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
@pytest.mark.parametrize("plaintext", ["", "hello", "x" * 4096, "é-秘密-" * 1500])
def test_a_protector_round_trips_small_and_large_values(plaintext: str, algorithm: AeadAlgorithm, sensitive: None) -> None:
    with KeyRing(DefaultFormatProvider(100_000)) as ring:
        ring.add(1, new_key(algorithm))
        protector = ring.create_protector("purpose")
        formatted = protector.encrypt(plaintext)

        assert reveal(protector, formatted) == plaintext
        result = bytearray(protector.get_max_decrypted_length(formatted))
        assert bytes(result[: protector.decrypt(formatted, result)]) == plaintext.encode()


def test_a_protector_leaves_a_too_small_buffer_untouched() -> None:
    # .NET's GetChars wrote what fit before it threw; here the plaintext is bytes, and the size is
    # checked before anything is written.
    with ring_with_one_key() as ring:
        protector = ring.create_protector("purpose")
        formatted = protector.encrypt("SECRET-VALUE")
        result = bytearray(b"\xaa" * 8)
        with pytest.raises(ValueError, match="too small"):
            protector.decrypt(formatted, result)
        assert result == bytearray(b"\xaa" * 8)


def test_a_protector_refuses_another_name_another_version_and_malformed_input() -> None:
    with ring_with_one_key() as ring:
        formatted = ring.create_protector("purpose-a").encrypt("hello")
        with pytest.raises(AuthenticationTagMismatchError):
            ring.create_protector("purpose-b").decrypt(formatted, bytearray(16))
        with pytest.raises(KeyNotFoundError):
            ring.create_protector("purpose-a").decrypt(formatted.replace("::v1::", "::v99::"), bytearray(16))
        with pytest.raises(EncryptedFormatError):
            ring.create_protector("purpose-a").decrypt("not-a-valid-format", bytearray(16))


def test_a_value_under_one_algorithm_fails_under_the_other_at_the_same_version() -> None:
    dek = os.urandom(32)
    with KeyRing(DefaultFormatProvider()) as aes, KeyRing(DefaultFormatProvider()) as chacha:
        aes.add(1, DataEncryptionKey(InMemoryCryptoProvider._from_dek(AeadAlgorithm.AES_256_GCM, bytearray(dek))))
        chacha.add(1, DataEncryptionKey(InMemoryCryptoProvider._from_dek(AeadAlgorithm.CHACHA20_POLY1305, bytearray(dek))))
        formatted = aes.create_protector("purpose").encrypt("hello")
        with pytest.raises(AuthenticationTagMismatchError):
            chacha.create_protector("purpose").decrypt(formatted, bytearray(16))


def test_a_protector_uses_the_rings_format_provider_and_propagates_key_failures() -> None:
    recording = RecordingFormatProvider()
    with ring_with_one_key(recording) as ring:
        formatted = ring.create_protector("purpose").encrypt("hello")
        assert reveal(ring.create_protector("purpose"), formatted) == "hello"
        assert recording.format_called and recording.parse_called

    class Throwing(TrackingKey):
        def encrypt(self, plaintext: WritableBuffer, *, aad: Buffer = b"") -> bytes:
            raise RuntimeError("encrypt failed")

    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, Throwing())
        with pytest.raises(RuntimeError, match="encrypt failed"):
            ring.create_protector("purpose").encrypt("hello")


# --- KeyRingBuilder ---------------------------------------------------------------------------


def test_builder_configuration_and_its_limits() -> None:
    assert KeyRingBuilder().with_service_name("my.service").service_name == "my.service"
    for bad in (".service", "my..service", "my-service", ""):
        with pytest.raises(ValueError):
            KeyRingBuilder().with_service_name(bad)
    with pytest.raises(TypeError):
        KeyRingBuilder().with_service_name(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="already registered"):
        KeyRingBuilder().with_key_file(1, "a.bin").with_key_file(1, "b.bin")


def test_algorithm_and_storage_settings_refuse_what_isnt_one() -> None:
    b = KeyRingBuilder()
    assert b.algorithm is AeadAlgorithm.AES_256_GCM and b.ephemeral_key_storage is EphemeralKeyStorage.MANAGED
    assert b.with_algorithm(AeadAlgorithm.CHACHA20_POLY1305).algorithm is AeadAlgorithm.CHACHA20_POLY1305
    assert b.with_algorithm(1).algorithm is AeadAlgorithm.AES_256_GCM  # type: ignore[arg-type]
    assert b.with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE).ephemeral_key_storage is EphemeralKeyStorage.NATIVE
    with pytest.raises(ValueError, match="AeadAlgorithm"):
        KeyRingBuilder().with_algorithm(None)  # type: ignore[arg-type]
    for bad in (0, 3, True, "AES_256_GCM"):
        with pytest.raises(ValueError, match="AeadAlgorithm"):
            KeyRingBuilder().with_algorithm(bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="AeadAlgorithm"):
            KeyRingBuilder().with_key_file(1, "a.bin", bad)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="AeadAlgorithm"):
            KeyRingBuilder().with_ephemeral_key(1, bad)  # type: ignore[arg-type]
    for storage in (2, -1, True, "MANAGED", None):
        with pytest.raises(ValueError, match="EphemeralKeyStorage"):
            KeyRingBuilder().with_ephemeral_key_storage(storage)  # type: ignore[arg-type]


def test_build_with_missing_configuration_names_what_is_missing() -> None:
    with pytest.raises(RuntimeError, match="A crypto provider factory is required"):
        KeyRingBuilder().with_ephemeral_key(1).build()
    with pytest.raises(RuntimeError, match="At least one key file or ephemeral key"):
        builder().build()
    with pytest.raises(RuntimeError, match="A service name is required with key files"):
        builder(RecordingFactory()).with_key_file(1, "v1.key").build()
    with pytest.raises(RuntimeError, match="A service name is required with native ephemeral keys"):
        builder(RecordingFactory()).with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE).with_ephemeral_key(1).build()


def test_build_gives_a_working_ring_whose_highest_version_is_current() -> None:
    recording = RecordingFormatProvider()
    with builder(RecordingFactory()).with_service_name(SERVICE).with_key_file(1, "v1.key").with_key_file(2, "v2.key").with_ephemeral_key(3) \
            .with_format_provider(recording).build() as ring:
        assert ring.current_version == 3
        protector = ring.create_protector("purpose")
        assert reveal(protector, protector.encrypt("hello")) == "hello"
        assert recording.format_called


def test_build_hands_the_factory_each_key_files_full_path_and_never_touches_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    factory = RecordingFactory()
    with builder(factory).with_service_name(SERVICE).with_key_file(2, Path("keys") / "v2.key").with_key_file(1, "/does/not/exist/v1.key").build():
        pass
    assert factory.key_files == [(SERVICE, os.path.abspath("/does/not/exist/v1.key"), AeadAlgorithm.AES_256_GCM),
                                 (SERVICE, str(tmp_path / "keys" / "v2.key"), AeadAlgorithm.AES_256_GCM)]
    assert not (tmp_path / "keys").exists()


def test_build_refuses_one_key_file_at_two_versions_before_opening_any(tmp_path: Path) -> None:
    factory = RecordingFactory()
    with pytest.raises(RuntimeError, match=r"registered at versions 1 and 2; each key file holds one DEK"):
        builder(factory).with_service_name(SERVICE).with_key_file(1, tmp_path / "v.key").with_key_file(2, tmp_path / "x" / ".." / "v.key").build()
    assert factory.key_files == []


def test_each_key_takes_its_own_algorithm_or_the_rings_default() -> None:
    factory = RecordingFactory()
    with builder(factory).with_service_name(SERVICE).with_algorithm(AeadAlgorithm.CHACHA20_POLY1305) \
            .with_key_file(1, "v1.key").with_key_file(2, "v2.key", AeadAlgorithm.AES_256_GCM) \
            .with_ephemeral_key(3).with_ephemeral_key(4, AeadAlgorithm.AES_256_GCM).without_ephemeral_key_rotation().build() as ring:
        assert [algorithm for _, _, algorithm in factory.key_files] == [AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM]
        assert factory.ephemeral == [AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM]
        assert [ring.get(v).algorithm for v in (1, 2, 3, 4)] == [AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM,
                                                              AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM]


def test_native_ephemeral_storage_mints_every_ephemeral_key_through_the_native_factory() -> None:
    factory = RecordingFactory()
    with builder(factory).with_service_name(SERVICE).with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE) \
            .with_ephemeral_key(1, AeadAlgorithm.CHACHA20_POLY1305).build() as ring:
        assert factory.native_ephemeral == [(SERVICE, AeadAlgorithm.CHACHA20_POLY1305)] and factory.ephemeral == []
        assert ring._rotate(ring._create_ephemeral_key, None, KeyRing.SCHEDULE_TRIGGER, None, never_stopping)  # type: ignore[arg-type]
        assert factory.native_ephemeral == [(SERVICE, AeadAlgorithm.CHACHA20_POLY1305)] * 2 and factory.ephemeral == []


def test_the_managed_factory_opens_no_key_file_and_makes_no_native_key_and_the_build_closes_what_it_made() -> None:
    with pytest.raises(PlatformNotSupportedError, match="only the native library reads key files"):
        builder().with_service_name(SERVICE).with_key_file(1, "v1.key").build()
    with pytest.raises(PlatformNotSupportedError, match="native library"):
        builder().with_service_name(SERVICE).with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE).with_ephemeral_key(1).build()


def test_a_failed_build_closes_every_provider_it_created() -> None:
    duplicate = RecordingFactory()
    with pytest.raises(ValueError):
        builder(duplicate).with_service_name(SERVICE).with_key_file(1, "v1.key").with_ephemeral_key(1).build()
    assert len(duplicate.providers) == 2

    class FailingSecond(RecordingFactory):
        def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
            if self.key_files:
                raise FileNotFoundError(key_file_path)
            return super().open_key_file(service_name, key_file_path, algorithm)

    missing = FailingSecond()
    with pytest.raises(FileNotFoundError):
        builder(missing).with_service_name(SERVICE).with_key_file(1, "v1.key").with_key_file(2, "v2.key").build()
    assert len(missing.providers) == 1

    for provider in duplicate.providers + missing.providers:
        with pytest.raises(ObjectClosedError):
            provider.encrypt(bytearray(b"\x01"), b"", bytearray(64))


def test_the_built_ring_owns_its_providers() -> None:
    factory = RecordingFactory()
    builder(factory).with_ephemeral_key(1).build().close()
    with pytest.raises(ObjectClosedError):
        factory.providers[0].encrypt(bytearray(b"\x01"), b"", bytearray(64))


# --- Ephemeral key rotation -------------------------------------------------------------------

FAST = timedelta(milliseconds=150)


def never_stopping() -> bool:
    return False


def test_rotation_and_retention_settings_and_their_limits() -> None:
    b = KeyRingBuilder()
    assert b.ephemeral_key_rotation_interval == timedelta(hours=24) == KeyRingBuilder.DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL
    assert b.ephemeral_key_retention == timedelta(hours=24)
    assert b.with_ephemeral_key_rotation(timedelta(hours=6)).ephemeral_key_rotation_interval == timedelta(hours=6)
    b.with_ephemeral_key_rotation(KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL)
    for bad in (timedelta(minutes=59), timedelta(0), KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL + timedelta(milliseconds=1)):
        with pytest.raises(ValueError):
            KeyRingBuilder().with_ephemeral_key_rotation(bad)
    assert b.without_ephemeral_key_rotation().ephemeral_key_rotation_interval is None
    assert b.with_ephemeral_key_retention(timedelta(minutes=1)).ephemeral_key_retention == timedelta(minutes=1)
    with pytest.raises(ValueError):
        KeyRingBuilder().with_ephemeral_key_retention(timedelta(seconds=59))


def test_a_ring_with_an_ephemeral_key_rotates_and_old_values_still_decrypt() -> None:
    logger, handler = recording_logger()
    with builder().with_ephemeral_key(1)._with_ephemeral_key_rotation_for_testing(FAST).with_logger(logger).build() as ring:
        protector = ring.create_protector("rotation")
        under_v1 = protector.encrypt("written under v1")
        assert ring.ephemeral_key_rotation_interval == FAST

        time.sleep(FAST.total_seconds() * 4)

        before = ring.current_version
        assert before >= 3
        # Rotation keeps running in the background, so the version can advance around the encrypt.
        written = version_of(protector.encrypt("now"))
        assert before <= written <= ring.current_version
        assert reveal(protector, under_v1) == "written under v1"
        assert any(r.levelno == logging.INFO for r in handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATED))


def test_rotated_keys_keep_the_algorithm_of_the_version_they_replace() -> None:
    factory = RecordingFactory()
    with builder(factory).with_ephemeral_key(1, AeadAlgorithm.CHACHA20_POLY1305)._with_ephemeral_key_rotation_for_testing(FAST).build() as ring:
        time.sleep(FAST.total_seconds() * 3)
        assert ring.current_version >= 2
        assert set(factory.ephemeral) == {AeadAlgorithm.CHACHA20_POLY1305}
        assert ring.get_current().key.algorithm is AeadAlgorithm.CHACHA20_POLY1305


def test_key_files_alone_or_rotation_off_never_rotate_on_a_schedule() -> None:
    factory = RecordingFactory()
    with builder(factory).with_service_name(SERVICE).with_key_file(4, "v4.key")._with_ephemeral_key_rotation_for_testing(FAST).build() as files_only, \
            builder(factory).with_ephemeral_key(1).without_ephemeral_key_rotation()._with_ephemeral_key_retention_for_testing(FAST).build() as off:
        time.sleep(FAST.total_seconds() * 3)
        assert files_only.ephemeral_key_rotation_interval is None and files_only.current_version == 4
        # Retention is configured without the schedule too: an early rotation supersedes keys as well.
        assert off.ephemeral_key_rotation_interval is None and off.ephemeral_key_retention == FAST and off.current_version == 1
        assert len(factory.ephemeral) == 1


def test_a_key_file_above_every_ephemeral_version_is_refused_before_any_open_unless_rotation_is_off() -> None:
    factory = RecordingFactory()

    # The first rotation would land above the key file and take over as current, under a key gone after a restart.
    with pytest.raises(RuntimeError, match=r"Key file version 5 is above every ephemeral version.*call without_ephemeral_key_rotation\(\)\."):
        builder(factory).with_service_name(SERVICE).with_key_file(5, "v5.key").with_ephemeral_key(1).with_ephemeral_key(2).build()
    assert factory.key_files == [] and factory.providers == []

    with builder(factory).with_service_name(SERVICE).with_key_file(5, "v5.key").with_ephemeral_key(1).without_ephemeral_key_rotation().build() as ring:
        assert ring.current_version == 5 and ring.ephemeral_key_rotation_interval is None


def test_a_failed_rotation_keeps_the_current_key_and_logs_and_the_next_succeeds() -> None:
    class Flaky(RecordingFactory):
        armed = False
        failures = 0

        def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
            if self.armed and self.failures < 1:
                self.failures += 1
                raise CryptographicError("KEK unavailable")
            return super().create_ephemeral(algorithm)

    logger, handler = recording_logger()
    factory = Flaky()
    with builder(factory).with_ephemeral_key(1)._with_ephemeral_key_rotation_for_testing(FAST).with_logger(logger).build() as ring:
        factory.armed = True
        time.sleep(FAST.total_seconds() * 4)

        (failure,) = handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_FAILED)
        assert failure.levelno == logging.ERROR and "version 1 stays current" in failure.getMessage()
        assert ring.current_version >= 2


def test_close_stops_rotation_even_while_a_rotation_waits_on_the_kek() -> None:
    factory = RecordingFactory()
    ring = builder(factory).with_ephemeral_key(1)._with_ephemeral_key_rotation_for_testing(FAST).build()
    ring.close()
    calls = len(factory.ephemeral)
    time.sleep(FAST.total_seconds() * 3)
    assert len(factory.ephemeral) == calls

    hanging = threading.Event()
    release = threading.Event()

    class Hanging(RecordingFactory):
        armed = False

        def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
            if self.armed:
                hanging.set()
                release.wait(10)
            return super().create_ephemeral(algorithm)

    hanging_factory = Hanging()
    ring = builder(hanging_factory).with_ephemeral_key(1)._with_ephemeral_key_rotation_for_testing(FAST).build()
    hanging_factory.armed = True
    assert hanging.wait(10)
    started = time.monotonic()
    ring.close()
    assert time.monotonic() - started < 1  # never waits on the hung KEK call

    release.set()
    time.sleep(0.3)
    # The late key found the ring closed and closed itself.
    with pytest.raises(ObjectClosedError):
        hanging_factory.providers[-1].encrypt(bytearray(b"\x01"), b"", bytearray(64))


def test_a_rotating_ring_retires_superseded_keys_once_their_retention_passes() -> None:
    logger, handler = recording_logger()
    factory = RecordingFactory()
    with builder(factory).with_ephemeral_key(1)._with_ephemeral_key_rotation_for_testing(FAST) \
            ._with_ephemeral_key_retention_for_testing(FAST * 2.5).with_logger(logger).build() as ring:
        protector = ring.create_protector("retention")
        under_v1 = protector.encrypt("written under v1")

        time.sleep(FAST.total_seconds() * 8)

        assert ring.find(1) is None
        with pytest.raises(KeyNotFoundError):
            protector.decrypt(under_v1, bytearray(64))
        assert any("version 1 " in r.getMessage() for r in handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_RETIRED))
        with pytest.raises(ObjectClosedError):
            factory.providers[0].encrypt(bytearray(b"\x01"), b"", bytearray(64))
        current = ring.current_version
        assert current >= 5 and ring.find(current) is not None and ring.find(current - 1) is not None
        assert reveal(protector, protector.encrypt("still works")) == "still works"


def test_retire_keeps_a_superseded_key_until_its_retention_has_passed() -> None:
    logger, handler = recording_logger()
    with KeyRing(DefaultFormatProvider()) as ring:
        superseded = TrackingKey()
        ring.add(1, superseded)
        ring._configure_ephemeral_key_retention(timedelta(hours=1), [1])

        assert ring._rotate_ephemeral_key(TrackingKey, logger, never_stopping)
        assert ring.find(1) is not None

        ring._retire_superseded_ephemeral_keys(time.monotonic_ns() + 59 * 60 * 10**9, logger, never_stopping)
        assert ring.find(1) is not None and not superseded.closed

        ring._retire_superseded_ephemeral_keys(time.monotonic_ns() + 61 * 60 * 10**9, logger, never_stopping)
        assert ring.find(1) is None and superseded.closed and ring.current_version == 2
        (retired,) = handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_RETIRED)
        assert "version 1 " in retired.getMessage()


def test_retire_never_touches_key_files_or_the_current_key_and_needs_retention() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        key_file, ephemeral = TrackingKey(), TrackingKey()
        ring.add(1, key_file)
        ring.add(2, ephemeral)
        ring._configure_ephemeral_key_retention(timedelta(hours=1), [2])

        assert ring._rotate_ephemeral_key(TrackingKey, None, never_stopping)
        ring._retire_superseded_ephemeral_keys(time.monotonic_ns() + 365 * 86400 * 10**9, None, never_stopping)

        assert ring.find(1) is not None and not key_file.closed
        assert ring.find(2) is None and ephemeral.closed
        assert ring.find(3) is not None and ring.current_version == 3

    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        assert ring._rotate_ephemeral_key(TrackingKey, None, never_stopping)
        ring._retire_superseded_ephemeral_keys(time.monotonic_ns() + 365 * 86400 * 10**9, None, never_stopping)
        assert ring.ephemeral_key_retention is None and ring.find(1) is not None


def test_retire_removes_a_key_whose_close_fails_and_logs_it() -> None:
    logger, handler = recording_logger()
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey(throw_on_close=True))
        ring._configure_ephemeral_key_retention(timedelta(minutes=1), [1])
        assert ring._rotate_ephemeral_key(TrackingKey, logger, never_stopping)

        ring._retire_superseded_ephemeral_keys(time.monotonic_ns() + 2 * 60 * 10**9, logger, never_stopping)

        assert ring.find(1) is None
        (failure,) = handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_RETIREMENT_FAILED)
        assert failure.levelno == logging.ERROR


def test_rotate_closes_a_key_it_could_not_add_and_refuses_at_the_last_version() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        made = TrackingKey()

        def take_version_two_first() -> TrackingKey:
            ring.add(2, TrackingKey())
            return made

        assert not ring._rotate_ephemeral_key(take_version_two_first, None, never_stopping)
        assert made.closed and ring.current_version == 2

    logger, handler = recording_logger()
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(2**31 - 1, TrackingKey())
        created: list[int] = []
        assert not ring._rotate_ephemeral_key(lambda: created.append(1) or TrackingKey(), logger, never_stopping)  # type: ignore[func-returns-value]
        assert created == []
        (entry,) = handler.records
        assert entry.exc_info is not None and "no higher version" in str(entry.exc_info[1])


def test_rotate_during_shutdown_reraises_and_still_closes_its_key() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        made = TrackingKey()
        stopping = threading.Event()

        def fail_during_shutdown() -> TrackingKey:
            stopping.set()
            ring.add(2, TrackingKey())  # makes the rotation's own add fail
            return made

        with pytest.raises(ValueError):
            ring._rotate_ephemeral_key(fail_during_shutdown, None, stopping.is_set)
        assert made.closed


def test_rotate_keeps_the_new_key_open_when_the_applications_logger_raises_after_it_was_added() -> None:
    logger, _ = recording_logger()

    def raising_filter(record: logging.LogRecord) -> bool:
        raise RuntimeError("the application's log filter failed")

    logger.addFilter(raising_filter)
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        made = TrackingKey()

        assert ring._rotate_ephemeral_key(lambda: made, logger, never_stopping)
        assert ring.current_version == 2 and ring.find(2) is made and not made.closed


def test_rotation_thread_keeps_rotating_after_an_escaping_failure() -> None:
    logger, handler = recording_logger()
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        calls: list[int] = []
        second_call = threading.Event()

        def fail_once(*args: object) -> bool:
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("the application's tracer failed")
            second_call.set()
            return True

        ring._rotate = fail_once  # type: ignore[method-assign, assignment]
        thread = threading.Thread(target=ring._run_rotation, args=(0.01, lambda _algorithm: TrackingKey(), logger), daemon=True)
        thread.start()
        assert second_call.wait(5)
        ring.close()
        thread.join(5)

    assert not thread.is_alive()
    (failure, *_) = handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_FAILED)
    assert failure.exc_info is not None and "tracer failed" in str(failure.exc_info[1])


def test_rotate_records_a_span_tagged_with_the_new_version_and_its_trigger(spans: InMemorySpanExporter) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(41, TrackingKey())
        assert ring._rotate_ephemeral_key(TrackingKey, None, never_stopping)

    (rotation,) = [s for s in spans.get_finished_spans() if s.name == SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL]
    assert rotation.attributes is not None
    assert rotation.attributes[AttributeNames.KEY_VERSION] == 42
    assert rotation.attributes[AttributeNames.TRIGGER] == "schedule"


# --- Early rotation ---------------------------------------------------------------------------


def wait_for(condition: object, timeout: float = 5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():  # type: ignore[operator]
            return True
        time.sleep(0.01)
    return False


def exhaust(protector: abstractions.DataProtector, times: int) -> list[str]:
    return [protector.encrypt(f"value {i}") for i in range(times)]


@pytest.mark.parametrize("rotation", ["scheduled", "off"])
def test_an_ephemeral_key_at_its_limit_rotates_early_and_the_failing_call_still_raises(rotation: str, spans: InMemorySpanExporter) -> None:
    logger, handler = recording_logger()
    factory = RecordingFactory(limit=2)
    configured = builder(factory).with_ephemeral_key(1, AeadAlgorithm.CHACHA20_POLY1305).with_logger(logger)
    configured = configured.without_ephemeral_key_rotation() if rotation == "off" else configured
    with configured.build() as ring:
        protector = ring.create_protector("early")
        written = exhaust(protector, 2)

        with pytest.raises(EncryptionLimitReachedError):
            protector.encrypt("refused")
        assert wait_for(lambda: ring.current_version == 2)

        assert version_of(protector.encrypt("after")) == 2
        assert ring.get(2).algorithm is AeadAlgorithm.CHACHA20_POLY1305
        assert [reveal(protector, value) for value in written] == ["value 0", "value 1"]
        (started,) = handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_STARTED)
        assert started.levelno == logging.INFO and "version 1 can no longer encrypt" in started.getMessage()
        assert handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATED)
    triggers = [s.attributes[AttributeNames.TRIGGER] for s in spans.get_finished_spans()  # type: ignore[index]
                if s.name == SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL]
    assert triggers == ["limit"]


def test_a_burst_of_refusals_starts_one_early_rotation_and_later_ones_wait_out_the_gap() -> None:
    release = threading.Event()

    class Slow(RecordingFactory):
        def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
            if self.providers:
                release.wait(10)
            return super().create_ephemeral(algorithm)

    factory = Slow(limit=1)
    with builder(factory).with_ephemeral_key(1).without_ephemeral_key_rotation().build() as ring:
        protector = ring.create_protector("burst")
        protector.encrypt("one")
        for _ in range(20):
            with pytest.raises(EncryptionLimitReachedError):
                protector.encrypt("refused")
        release.set()
        assert wait_for(lambda: ring.current_version == 2)
        time.sleep(0.1)
        assert len(factory.ephemeral) == 2  # the build's key and one rotation

        # Version 2 runs out at once, but an early rotation started under a minute ago.
        protector.encrypt("two")
        with pytest.raises(EncryptionLimitReachedError):
            protector.encrypt("refused")
        time.sleep(0.2)
        assert ring.current_version == 2 and len(factory.ephemeral) == 2

        ring._early_rotation_minimum_gap = 0
        with pytest.raises(EncryptionLimitReachedError):
            protector.encrypt("refused")
        assert wait_for(lambda: ring.current_version == 3)
    assert timedelta(minutes=1) == KeyRing.EARLY_ROTATION_MINIMUM_GAP


def test_key_files_and_superseded_ephemeral_keys_never_rotate_early() -> None:
    class Limited(RecordingFactory):
        def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
            self.key_files.append((service_name, key_file_path, algorithm))
            return self._made(algorithm, 1)

    factory = Limited(limit=1)
    with builder(factory).with_service_name(SERVICE).with_key_file(5, "v5.key").without_ephemeral_key_rotation().build() as ring:
        ring.create_protector("file").encrypt("one")
        with pytest.raises(EncryptionLimitReachedError):
            ring.create_protector("file").encrypt("refused")
        time.sleep(0.2)
        assert ring.current_version == 5 and factory.ephemeral == []

    with builder(factory).with_ephemeral_key(1).without_ephemeral_key_rotation().build() as ring:
        superseded = ring.get(1)
        ring.add(2, new_key())
        superseded.encrypt(bytearray(b"one"))
        with pytest.raises(EncryptionLimitReachedError):
            superseded.encrypt(bytearray(b"refused"))
        time.sleep(0.2)
        assert ring.current_version == 2 and len(factory.ephemeral) == 1


def test_an_early_rotation_that_fails_is_logged_and_the_key_stays_current() -> None:
    class Failing(RecordingFactory):
        def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
            if self.providers:
                raise CryptographicError("KEK unavailable")
            return super().create_ephemeral(algorithm)

    logger, handler = recording_logger()
    with builder(Failing(limit=1)).with_ephemeral_key(1).without_ephemeral_key_rotation().with_logger(logger).build() as ring:
        protector = ring.create_protector("failing")
        protector.encrypt("one")
        with pytest.raises(EncryptionLimitReachedError):
            protector.encrypt("refused")
        assert wait_for(lambda: bool(handler.with_event_id(HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_FAILED)))
        assert ring.current_version == 1


def test_an_early_rotation_waiting_behind_one_that_replaced_its_version_does_nothing() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        made: list[TrackingKey] = []

        def create(_algorithm: AeadAlgorithm) -> TrackingKey:
            made.append(TrackingKey())
            return made[-1]

        assert ring._rotate(create, None, KeyRing.SCHEDULE_TRIGGER, None, never_stopping)
        assert not ring._rotate(create, None, KeyRing.LIMIT_TRIGGER, (1, EncryptionLimitReachedError("late")), never_stopping)
        assert ring.current_version == 2 and len(made) == 1


def test_a_closed_ring_starts_no_early_rotation() -> None:
    factory = RecordingFactory(limit=1)
    ring = builder(factory).with_ephemeral_key(1).without_ephemeral_key_rotation().build()
    key = ring.get(1)
    key.encrypt(bytearray(b"one"))
    ring.close()
    ring._report_encryption_limit_reached(1, EncryptionLimitReachedError("after close"))
    time.sleep(0.1)
    assert len(factory.ephemeral) == 1


# --- Pipeline interop -------------------------------------------------------------------------

ID = "Pipeline:Secret"


def ring_holding(key: bytes, version: int = 3) -> KeyRing:
    ring = KeyRing(DefaultFormatProvider())
    ring.add(version, DataEncryptionKey(InMemoryCryptoProvider._from_dek(AeadAlgorithm.AES_256_GCM, bytearray(key))))
    return ring


def test_pipeline_values_decrypt_through_a_ring_protector_for_the_identifiers_purpose() -> None:
    with PipelineDataProtector(DefaultFormatProvider(), 3) as pipeline:
        formatted = pipeline.encrypt("hello", ID)
        key = base64.b64decode(bytes(pipeline.get_key_as_base64()))

        with ring_holding(key) as ring:
            assert reveal(ring.create_protector(ProtectedConfigurationPurpose.for_key(ID)), formatted) == "hello"
            assert reveal(ring.create_protector(ProtectedConfigurationPurpose.for_key(ID.upper())), formatted) == "hello"
            with pytest.raises(AuthenticationTagMismatchError):
                ring.create_protector(ID).decrypt(formatted, bytearray(16))
            with pytest.raises(AuthenticationTagMismatchError):
                ring.create_protector(ProtectedConfigurationPurpose.for_key("Pipeline:Other")).decrypt(formatted, bytearray(16))

            # And the reverse: what the ring writes under the purpose, the pipeline reads.
            written = ring.create_protector(ProtectedConfigurationPurpose.for_key(ID)).encrypt("from the ring")
            result = bytearray(pipeline.get_max_decrypted_length(written))
            assert result[: pipeline.decrypt(written, ID, result)].decode() == "from the ring"


@pytest.mark.parametrize("version", [-(2**31) - 1, 2**31])
def test_a_version_outside_the_signed_32_bit_range_is_refused_everywhere(version: int) -> None:
    with pytest.raises(ValueError, match="key_version must be between"):
        DefaultFormatProvider().format(version, VALUE)
    with KeyRing(DefaultFormatProvider()) as ring, pytest.raises(ValueError, match="version must be between"):
        ring.add(version, TrackingKey())
    with pytest.raises(ValueError, match="version must be between"):
        KeyRingBuilder().with_key_file(version, "a.bin")
    with pytest.raises(ValueError, match="version must be between"):
        KeyRingBuilder().with_ephemeral_key(version)


# --- Rotation callbacks (M3) --------------------------------------------------------------------


def test_a_rotation_callback_runs_before_the_same_rotation_retires_the_superseded_key() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        ring._configure_ephemeral_key_retention(timedelta(0), [1])
        seen: list[tuple[int, bool]] = []

        def on_rotated(version: int) -> None:
            # The version this rotation supersedes - with no retention, retired by this same rotation - is still there.
            seen.append((version, ring.find(version - 1) is not None))

        ring.add_rotation_callback(on_rotated)
        assert ring._rotate_ephemeral_key(TrackingKey, None, never_stopping)

        assert seen == [(2, True)]
        assert ring.find(1) is None  # retired by the same rotation, after its callback ran


def test_a_rotation_callback_runs_only_when_an_added_version_supersedes_the_current_one() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        seen: list[int] = []
        callback = seen.append
        ring.add_rotation_callback(callback)

        ring.add(5, TrackingKey())  # the first key: nothing superseded
        ring.add(3, TrackingKey())  # below the current version
        ring.add(7, TrackingKey())

        assert seen == [7]


def test_an_exception_from_a_rotation_callback_is_ignored_and_later_callbacks_still_run() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        seen: list[int] = []

        def failing(_version: int) -> None:
            raise RuntimeError("callback failed")

        recording = seen.append
        ring.add_rotation_callback(failing)
        ring.add_rotation_callback(recording)

        ring.add(2, TrackingKey())

        assert ring.current_version == 2
        assert seen == [2]


def test_a_rotation_callback_is_held_weakly() -> None:
    import gc

    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, TrackingKey())
        seen: list[int] = []

        def on_rotated(version: int) -> None:
            seen.append(version)

        ring.add_rotation_callback(on_rotated)
        del on_rotated
        gc.collect()
        ring.add(2, TrackingKey())

        assert seen == []
        assert ring._rotation_callbacks == []
        with pytest.raises(TypeError):
            ring.add_rotation_callback(None)  # type: ignore[arg-type]


# --- Text and forks ---------------------------------------------------------------------------


def test_a_protector_refuses_text_with_an_unpaired_surrogate_without_quoting_it() -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, new_key())
        with pytest.raises(ValueError, match="unpaired surrogate") as raised:
            ring.create_protector("orders").encrypt("pass\udc00word")
        assert "pass" not in str(raised.value)


def test_a_ring_in_a_forked_process_refuses_to_encrypt_but_decrypts(monkeypatch: pytest.MonkeyPatch) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, new_key())
        protector = ring.create_protector("orders")
        encrypted = protector.encrypt("before")
        pid = os.getpid()
        monkeypatch.setattr(os, "getpid", lambda: pid + 1)
        result = bytearray(32)
        assert result[:protector.decrypt(encrypted, result)] == b"before"
        with pytest.raises(RuntimeError) as raised:
            protector.encrypt("after")
        assert str(raised.value) == (
            f"This key ring was built in process {pid}, and this is {pid + 1}, a fork of it: its ephemeral key rotation stopped at the fork, and "
            "each process would count its keys' encryptions separately. Build the ring after forking (in each worker); decryption still works.")
        monkeypatch.undo()
        assert protector.encrypt("after").startswith("enc::v1::")


FORK_SCRIPT = """
import os
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider, KeyRing
ring = KeyRing(DefaultFormatProvider())
ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
protector = ring.create_protector("orders")
encrypted = protector.encrypt("before")
pid = os.fork()
if pid == 0:
    result = bytearray(32)
    ok = result[:protector.decrypt(encrypted, result)] == b"before"
    try:
        protector.encrypt("after")
        ok = False
    except RuntimeError:
        pass
    os._exit(0 if ok else 1)
print(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork is POSIX's")
def test_a_real_fork_refuses_to_encrypt_but_decrypts() -> None:
    # In a process of its own, with one thread: forking the test run's would copy its locks.
    completed = subprocess.run([sys.executable, "-c", FORK_SCRIPT], capture_output=True, text=True, timeout=60, check=True)
    assert completed.stdout.strip() == "0"
