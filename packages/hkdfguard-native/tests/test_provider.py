"""NativeCryptoProvider over a fake native table (native-integration-v1 §6.3, §14.3): plaintext
zeroed on every path, pre-checks that never reach native code, refused written counts, buffers
passed straight through, and the §12 one-time logs."""

from __future__ import annotations

import base64
import logging
from collections.abc import Buffer

import pytest
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    AuthenticationTagMismatchError,
    CryptographicError,
    ObjectClosedError,
)
from hkdfguard.diagnostics import HkdfGuardEventId, HkdfGuardLog
from hkdfguard.native import NativeCryptoProvider, NativeCryptoProviderFactory
from hkdfguard.native.interop import HkdfGuardNative, NativeLibraryNotFoundError, NativeStatus
from native_fake_test_support import (
    ALGORITHMS,
    ALGORITHMS_AND_STORAGE,
    SERVICE,
    STORAGE_IDS,
    CallKind,
    FakeNativeAead,
    NativeCall,
    RaisingLogger,
    open_provider,
    recording_logger,
)

AAD = b"purpose"
SECRET = b"a secret worth keeping"


def plaintext() -> bytearray:
    return bytearray(SECRET)


def is_zero(data: Buffer) -> bool:
    return not any(memoryview(data).cast("B"))


storage = pytest.mark.parametrize(("algorithm", "wrapped"), ALGORITHMS_AND_STORAGE, ids=STORAGE_IDS)


@storage
def test_values_round_trip_in_the_value_form_with_the_librarys_nul_after_them(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    with open_provider(FakeNativeAead(), algorithm, wrapped) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))

        written = provider.encrypt(plaintext(), AAD, value)

        assert written == HkdfGuardNative.aead_value_length(len(SECRET))
        assert len(value) == written + 1
        assert value[written] == 0
        assert AeadValue.is_canonical(value[:written])
        result = bytearray(provider.get_max_plaintext_length(written))
        read = provider.decrypt(value[:written], AAD, result)
        assert result[:read] == SECRET
        assert provider.algorithm is algorithm
        assert provider.service_name == SERVICE
        assert (provider.key_file_path is None) == wrapped


@storage
def test_plaintext_is_zeroed_on_every_encrypt_path(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    native = FakeNativeAead()
    provider = open_provider(native, algorithm, wrapped)
    size = provider.get_value_buffer_length(len(SECRET))

    # Success.
    data = plaintext()
    provider.encrypt(data, AAD, bytearray(size))
    assert is_zero(data)

    # A value buffer too small: refused before the library.
    data = plaintext()
    with pytest.raises(ValueError, match="Value buffer too small"):
        provider.encrypt(data, AAD, bytearray(size - 1))
    assert is_zero(data)

    # The library refuses.
    native.intercept = lambda c: NativeStatus.SESSION_SUSPENDED if c.kind is CallKind.ENCRYPT else None
    data = plaintext()
    with pytest.raises(CryptographicError):
        provider.encrypt(data, AAD, bytearray(size))
    assert is_zero(data)
    native.intercept = None

    # The library reports a written count that can't be right.
    native.override_written = lambda _, w: w - 4
    data = plaintext()
    with pytest.raises(CryptographicError):
        provider.encrypt(data, AAD, bytearray(size))
    assert is_zero(data)
    native.override_written = None

    # The library raises.
    def boom(_: NativeCall) -> NativeStatus | None:
        raise RuntimeError("boom")

    native.intercept = boom
    data = plaintext()
    with pytest.raises(RuntimeError, match="boom"):
        provider.encrypt(data, AAD, bytearray(size))
    assert is_zero(data)
    native.intercept = None

    # Closed.
    provider.close()
    data = plaintext()
    with pytest.raises(ObjectClosedError):
        provider.encrypt(data, AAD, bytearray(size))
    assert is_zero(data)


@storage
def test_pre_checks_never_reach_the_library(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    native = FakeNativeAead()
    provider = open_provider(native, algorithm, wrapped)
    value = bytearray(provider.get_value_buffer_length(len(SECRET)))
    written = provider.encrypt(plaintext(), AAD, value)
    before = len(native.operations())

    with pytest.raises(ValueError, match="Value buffer too small"):
        provider.encrypt(plaintext(), AAD, bytearray(written))  # no room for the NUL
    with pytest.raises(ValueError, match="Value malformed"):
        provider.decrypt(value[:written - 1], AAD, bytearray(64))  # not a multiple of 4
    with pytest.raises(ValueError, match="Value malformed"):
        provider.decrypt(bytes(36), AAD, bytearray(64))  # under 40
    with pytest.raises(ValueError, match="Result buffer too small"):
        provider.decrypt(value[:written], AAD, bytearray(provider.get_max_plaintext_length(written) - 1))

    provider.close()
    with pytest.raises(ObjectClosedError):
        provider.encrypt(plaintext(), AAD, value)
    with pytest.raises(ObjectClosedError):
        provider.decrypt(value[:written], AAD, bytearray(64))

    assert len(native.operations()) == before


@storage
def test_a_written_count_other_than_the_values_length_is_refused_and_the_value_zeroed(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    native = FakeNativeAead()
    with open_provider(native, algorithm, wrapped) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))
        for delta in (-4, -1, 1, 4):
            native.override_written = lambda _, w, d=delta: w + d
            with pytest.raises(CryptographicError, match="reported writing"):
                provider.encrypt(plaintext(), AAD, value)
            assert is_zero(value)


@storage
def test_a_plaintext_count_outside_what_the_value_holds_is_refused_and_the_result_zeroed(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    native = FakeNativeAead()
    with open_provider(native, algorithm, wrapped) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))
        written = provider.encrypt(plaintext(), AAD, value)
        maximum = provider.get_max_plaintext_length(written)
        for reported in (-1, maximum + 1):
            native.override_written = lambda _, __, r=reported: r
            result = bytearray(maximum + 8)
            with pytest.raises(CryptographicError, match="bytes of plaintext"):
                provider.decrypt(value[:written], AAD, result)
            assert is_zero(result)


@storage
def test_buffers_are_passed_straight_through_never_copied(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    native = FakeNativeAead()
    with open_provider(native, algorithm, wrapped) as provider:
        data = bytearray(32)
        aad = bytearray(AAD)
        value = bytearray(provider.get_value_buffer_length(len(data)))
        written = provider.encrypt(data, aad, value)
        stored = memoryview(value)[:written]
        result = bytearray(provider.get_max_plaintext_length(written))

        provider.decrypt(stored, aad, result)

        encrypt, decrypt = native.operations()
        assert (encrypt.input, encrypt.output) == (data, value) and encrypt.input is data and encrypt.output is value
        assert decrypt.input is stored and decrypt.output is result
        if wrapped:
            # The same payload object on every call: the probe's, the encrypt's and the decrypt's.
            payloads = {id(c.payload_object) for c in native.calls if c.kind is not CallKind.GENERATE_AND_WRAP_DEK}
            assert len(payloads) == 1


@storage
def test_a_wrong_aad_fails_authentication_naming_the_keys_algorithm(algorithm: AeadAlgorithm, wrapped: bool) -> None:
    with open_provider(FakeNativeAead(), algorithm, wrapped) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))
        written = provider.encrypt(plaintext(), AAD, value)

        with pytest.raises(AuthenticationTagMismatchError, match=algorithm.name):
            provider.decrypt(value[:written], b"other", bytearray(provider.get_max_plaintext_length(written)))


def test_get_value_buffer_length_leaves_room_for_the_nul() -> None:
    with open_provider(FakeNativeAead(), AeadAlgorithm.AES_256_GCM, wrapped=False) as provider:
        for n in (0, 1, 2, 3, 100):
            assert provider.get_value_buffer_length(n) == AeadValue.get_length(n) + 1
        assert provider.get_max_plaintext_length(44) == AeadValue.get_max_plaintext_length(44)


def test_closing_a_key_file_releases_nothing_native_and_is_idempotent() -> None:
    native = FakeNativeAead()
    provider = open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=False)

    provider.close()
    provider.close()

    assert native.call_count(CallKind.RELEASE_WRAPPED_KEY) == 0


def test_closing_a_native_ephemeral_key_releases_it_once_then_zeroes_the_payload() -> None:
    native = FakeNativeAead()
    provider = open_provider(native, AeadAlgorithm.CHACHA20_POLY1305, wrapped=True)
    assert not provider._payload_is_zeroed

    provider.close()
    provider.close()

    [release] = [c for c in native.calls if c.kind is CallKind.RELEASE_WRAPPED_KEY]
    assert release.payload == native.generated_payloads[0]  # released before zeroing
    assert provider._payload_is_zeroed


def test_a_failed_release_is_logged_and_the_payload_still_zeroed() -> None:
    native = FakeNativeAead(release_status=NativeStatus.INTERNAL_ERROR)
    logger, records = recording_logger()
    provider = open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=True, logger=logger)

    provider.close()

    [entry] = records.records
    assert getattr(entry, HkdfGuardLog.EVENT_ID_KEY) == HkdfGuardEventId.OPERATION_FAILED
    assert entry.exc_info is not None and type(entry.exc_info[1]) is CryptographicError
    assert provider._payload_is_zeroed


class RaisingRelease(FakeNativeAead):
    def release_wrapped_key(self, service: str, payload: Buffer) -> NativeStatus:
        raise NativeLibraryNotFoundError("gone")


def test_a_release_that_raises_is_logged_and_the_payload_still_zeroed() -> None:
    logger, records = recording_logger()
    provider = NativeCryptoProviderFactory._with_native(RaisingRelease(), logger).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM)
    assert isinstance(provider, NativeCryptoProvider)

    provider.close()

    [entry] = records.records
    assert entry.exc_info is not None and type(entry.exc_info[1]) is NativeLibraryNotFoundError
    assert provider._payload_is_zeroed


def test_a_call_in_flight_keeps_the_payload_until_it_finishes() -> None:
    native = FakeNativeAead()
    provider: NativeCryptoProvider | None = None
    seen: list[bool] = []

    def close_during_encrypt(call: NativeCall) -> NativeStatus | None:
        if not call.is_probe and call.kind is CallKind.ENCRYPT and provider is not None and not seen:
            provider.close()
            seen.append(provider._payload_is_zeroed)  # the call still holds it
            seen.append(native.call_count(CallKind.RELEASE_WRAPPED_KEY) == 0)
        return None

    native.intercept = close_during_encrypt
    provider = open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=True)

    provider.encrypt(plaintext(), AAD, bytearray(provider.get_value_buffer_length(len(SECRET))))

    assert seen == [False, True]
    assert native.call_count(CallKind.RELEASE_WRAPPED_KEY) == 1
    assert provider._payload_is_zeroed


@pytest.mark.parametrize("wrapped", [False, True], ids=["key-file", "wrapped"])
def test_a_call_after_close_is_refused_even_while_another_is_in_flight(wrapped: bool) -> None:
    native = FakeNativeAead()
    provider: NativeCryptoProvider | None = None
    later: list[bytearray] = []

    def close_then_call_again(call: NativeCall) -> NativeStatus | None:
        if not call.is_probe and call.kind is CallKind.ENCRYPT and provider is not None and not later:
            value = bytearray(provider.get_value_buffer_length(len(SECRET)))
            provider.close()
            later.append(plaintext())
            with pytest.raises(ObjectClosedError):
                provider.encrypt(later[0], AAD, value)
            with pytest.raises(ObjectClosedError):
                provider.decrypt(bytearray(b"v1:AAAA"), AAD, bytearray(64))
        return None

    native.intercept = close_then_call_again
    provider = open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=wrapped)

    provider.encrypt(plaintext(), AAD, bytearray(provider.get_value_buffer_length(len(SECRET))))

    assert is_zero(later[0])
    assert len(native.operations()) == 1  # the refused calls never reached native code


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_suspension_is_logged_once_then_resumption_once(algorithm: AeadAlgorithm) -> None:
    native = FakeNativeAead()
    logger, records = recording_logger()
    with open_provider(native, algorithm, wrapped=False, logger=logger) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))

        native.intercept = lambda _: NativeStatus.SESSION_SUSPENDED
        for _ in range(3):
            with pytest.raises(CryptographicError, match="suspended"):
                provider.encrypt(plaintext(), AAD, value)
        native.intercept = None
        provider.encrypt(plaintext(), AAD, value)
        provider.encrypt(plaintext(), AAD, value)

        assert [(r.levelno, getattr(r, HkdfGuardLog.EVENT_ID_KEY)) for r in records.records] == [
            (logging.CRITICAL, HkdfGuardEventId.NATIVE_KEY_ACCESS_SUSPENDED),
            (logging.INFO, HkdfGuardEventId.NATIVE_KEY_ACCESS_RESUMED),
        ]
        assert all(str(provider.key_file_path) in r.getMessage() for r in records.records)


@pytest.mark.parametrize("wrapped", [False, True], ids=["key-file", "wrapped"])
@pytest.mark.parametrize(("status", "event", "level"), [
    (NativeStatus.ENCRYPTION_LIMIT_REACHED, HkdfGuardEventId.NATIVE_ENCRYPTION_LIMIT_REACHED, logging.ERROR),
    (NativeStatus.KEY_ROTATION_REQUIRED, HkdfGuardEventId.NATIVE_KEY_ROTATION_REQUIRED, logging.CRITICAL),
    (NativeStatus.PAYLOAD_EXPIRED, HkdfGuardEventId.NATIVE_PAYLOAD_EXPIRED, logging.CRITICAL),
], ids=lambda v: v.name if isinstance(v, NativeStatus) else None)
def test_key_limits_are_logged_once_at_their_level(status: NativeStatus, event: HkdfGuardEventId, level: int, wrapped: bool) -> None:
    native = FakeNativeAead()
    logger, records = recording_logger()
    with open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped, logger) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))
        native.intercept = lambda _: status

        for _ in range(3):
            with pytest.raises(CryptographicError):
                provider.encrypt(plaintext(), AAD, value)

        [entry] = records.records
        assert (entry.levelno, getattr(entry, HkdfGuardLog.EVENT_ID_KEY)) == (level, event)
        if status == NativeStatus.KEY_ROTATION_REQUIRED:
            assert ("rotates to a new ephemeral key" if wrapped else "new key file") in entry.getMessage()


def test_a_logger_that_raises_never_replaces_the_calls_exception_nor_fails_a_success() -> None:
    native = FakeNativeAead()
    with open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=False, logger=RaisingLogger()) as provider:
        value = bytearray(provider.get_value_buffer_length(len(SECRET)))

        native.intercept = lambda _: NativeStatus.SESSION_SUSPENDED
        with pytest.raises(CryptographicError, match="suspended"):
            provider.encrypt(plaintext(), AAD, value)
        native.intercept = None

        assert provider.encrypt(plaintext(), AAD, value) == len(value) - 1  # logs "resumed", which raises


def test_the_payload_appears_in_no_public_member_log_or_message() -> None:
    native = FakeNativeAead()
    logger, records = recording_logger()
    provider = open_provider(native, AeadAlgorithm.AES_256_GCM, wrapped=True, logger=logger)
    payload = native.generated_payloads[0]
    forms = [payload.hex(), payload.hex().upper(), base64.b64encode(payload).decode(), repr(payload)]
    value = bytearray(provider.get_value_buffer_length(len(SECRET)))
    texts = [repr(provider), str(provider)]

    for status in NativeStatus:
        if status is NativeStatus.OK:
            continue
        native.intercept = lambda _, s=status: s
        try:
            provider.encrypt(plaintext(), AAD, value)
        except Exception as error:
            texts.extend([str(error), repr(error), str(error.__cause__)])

    native.intercept = None
    native.release_status = NativeStatus.PAYLOAD_MALFORMED
    provider.close()
    texts.extend(r.getMessage() + str(r.exc_info) for r in records.records)

    # No public member hands the payload out.
    for name in dir(provider):
        if name.startswith("_"):
            continue
        member = getattr(provider, name)
        if not callable(member):
            assert not isinstance(member, (bytes, bytearray, memoryview)), name
            texts.append(repr(member))

    assert not [t for t in texts for f in forms if f in t]
