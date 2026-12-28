"""Real calls into the installed native library through HkdfGuardNative, against the provisioned
test service (hkdfguard_test_support.native_test_service): encrypt and decrypt through a key file,
the same through a wrapped key held in memory, and the refusals a caller relies on. Key files go in
key_file_directory, beneath the platform's key file root (native-integration-v1 §14.4); the ones
that open a session are shared_fresh_key_file's, since a process may hold only max_sessions."""

from __future__ import annotations

import base64
import os
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus
from hkdfguard_test_support import key_file_directory, native_test_service, outside_key_roots_directory, shared_fresh_key_file, write_key_file

pytestmark = pytest.mark.native

ALGORITHMS = [AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305]

PAYLOAD_FINGERPRINT_LENGTH = 32
"""A payload ends with its ciphertext and tag, then the 32-byte fingerprint of the KEK that wrapped
it (macOS: begins with the fingerprint, ends with the tag)."""


@pytest.fixture
def service() -> str:
    return native_test_service()


@pytest.fixture
def wrapped_service(service: str) -> str:
    if NativeCapabilities.WRAPPED not in HkdfGuardNative.capabilities():
        pytest.skip("The installed native library does not export the wrapped-key functions (0.9.4 or later).")
    return service


@pytest.fixture
def directory() -> Iterator[Path]:
    with key_file_directory() as directory:
        yield directory


# --- Helpers ----------------------------------------------------------------------------------------


def _check(status: NativeStatus, function: str) -> None:
    assert status == NativeStatus.OK, f"{function}: {status!r} ({HkdfGuardNative.describe(status)})"


def new_payload(service: str) -> bytes:
    buffer = bytearray(HkdfGuardNative.WRAPPED_MAX_LENGTH)
    status, written = HkdfGuardNative.generate_and_wrap_dek(service, buffer)
    _check(status, "generate_and_wrap_dek")
    return bytes(buffer[:written])


def new_key_file(service: str, directory: Path) -> str:
    return str(write_key_file(directory / f"{uuid.uuid4().hex}.key", new_payload(service)))


def encrypt(service: str, key_file: str, algorithm: AeadAlgorithm, aad: bytes, plaintext: bytes) -> bytes:
    value = bytearray(HkdfGuardNative.aead_value_length(len(plaintext)) + 1)
    status, written = HkdfGuardNative.encrypt(service, key_file, algorithm, aad, bytearray(plaintext), value)
    _check(status, "encrypt")
    assert value[written] == 0, "the NUL"
    return bytes(value[:written])


def decrypt(service: str, key_file: str, algorithm: AeadAlgorithm, aad: bytes, value: bytes) -> bytes:
    plaintext = bytearray(len(value))
    status, written = HkdfGuardNative.decrypt(service, key_file, algorithm, aad, value, plaintext)
    _check(status, "decrypt")
    return bytes(plaintext[:written])


def assert_decrypt_fails(service: str, key_file: str, algorithm: AeadAlgorithm, aad: bytes, value: bytes, expected: NativeStatus) -> None:
    plaintext = bytearray(b"\xaa" * len(value))
    status, _ = HkdfGuardNative.decrypt(service, key_file, algorithm, aad, value, plaintext)
    assert status == expected
    assert plaintext == bytearray(len(value))


def encrypt_wrapped(service: str, payload: bytes, algorithm: AeadAlgorithm, aad: bytes, plaintext: bytes) -> bytes:
    value = bytearray(HkdfGuardNative.aead_value_length(len(plaintext)) + 1)
    status, written = HkdfGuardNative.encrypt_wrapped(service, payload, algorithm, aad, bytearray(plaintext), value)
    _check(status, "encrypt_wrapped")
    return bytes(value[:written])


def decrypt_wrapped(service: str, payload: bytes, algorithm: AeadAlgorithm, aad: bytes, value: bytes) -> bytes:
    plaintext = bytearray(len(value))
    status, written = HkdfGuardNative.decrypt_wrapped(service, payload, algorithm, aad, value, plaintext)
    _check(status, "decrypt_wrapped")
    return bytes(plaintext[:written])


# --- The library ------------------------------------------------------------------------------------


def test_the_library_has_every_group_the_runtime_needs(service: str) -> None:
    capabilities = HkdfGuardNative.capabilities()
    assert NativeCapabilities.AEAD in capabilities, capabilities
    # Protected secrets are Linux only: the macOS and Windows libraries never export them.
    assert (NativeCapabilities.SECRETS in capabilities) == sys.platform.startswith("linux"), capabilities
    assert NativeCapabilities.HARDENING in capabilities, capabilities
    assert os.path.isfile(HkdfGuardNative.library_path())
    version = HkdfGuardNative.library_version()
    if sys.platform.startswith("linux"):
        assert version is None
    else:
        assert version is not None and version >= (0, 9, 4), version


# --- Key files --------------------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_a_key_file_round_trips_under_each_algorithm(service: str, directory: Path, algorithm: AeadAlgorithm) -> None:
    key_file = shared_fresh_key_file(service, algorithm)
    plaintext = os.urandom(1000)

    value = encrypt(service, key_file, algorithm, b"purpose", plaintext)

    assert len(value) == HkdfGuardNative.aead_value_length(len(plaintext))
    assert base64.b64encode(base64.b64decode(value, validate=True)) == value, "canonical base64"
    assert decrypt(service, key_file, algorithm, b"purpose", value) == plaintext


def test_an_empty_plaintext_round_trips(service: str, directory: Path) -> None:
    key_file = shared_fresh_key_file(service, AeadAlgorithm.AES_256_GCM)

    value = encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"")

    assert len(value) == 40
    assert decrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", value) == b""


def test_encrypting_twice_gives_different_values(service: str, directory: Path) -> None:
    key_file = shared_fresh_key_file(service, AeadAlgorithm.AES_256_GCM)

    first = encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"same")
    second = encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"same")

    assert first != second


def test_another_aad_or_another_algorithm_or_a_flipped_character_fails_authentication_and_zeroes_the_output(service: str, directory: Path) -> None:
    key_file = shared_fresh_key_file(service, AeadAlgorithm.AES_256_GCM)
    value = encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"purpose", b"secret")
    tampered = bytearray(value)
    tampered[20] = ord("B") if tampered[20] == ord("A") else ord("A")

    assert_decrypt_fails(service, key_file, AeadAlgorithm.AES_256_GCM, b"other", value, NativeStatus.CIPHERTEXT_AUTH_FAILED)
    assert_decrypt_fails(service, key_file, AeadAlgorithm.CHACHA20_POLY1305, b"purpose", value, NativeStatus.CIPHERTEXT_AUTH_FAILED)
    assert_decrypt_fails(service, key_file, AeadAlgorithm.AES_256_GCM, b"purpose", bytes(tampered), NativeStatus.CIPHERTEXT_AUTH_FAILED)


def test_a_value_that_is_not_strict_base64_is_malformed(service: str, directory: Path) -> None:
    key_file = shared_fresh_key_file(service, AeadAlgorithm.AES_256_GCM)
    value = encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"secret")

    assert_decrypt_fails(service, key_file, AeadAlgorithm.AES_256_GCM, b"", value[:-4], NativeStatus.CIPHERTEXT_AUTH_FAILED)  # truncated, still base64
    assert_decrypt_fails(service, key_file, AeadAlgorithm.AES_256_GCM, b"", value[:-1], NativeStatus.CIPHERTEXT_MALFORMED)  # not a multiple of 4
    assert_decrypt_fails(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"QUJD", NativeStatus.CIPHERTEXT_MALFORMED)  # too short


def test_a_missing_key_file_is_reported_by_the_library(service: str, directory: Path) -> None:
    status, _ = HkdfGuardNative.encrypt(service, str(directory / "missing.key"), AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(41))
    assert status == NativeStatus.FILE_NOT_FOUND


def test_a_key_file_holding_a_plaintext_key_is_refused_as_one(service: str, directory: Path) -> None:
    path = write_key_file(directory / "plain.key", os.urandom(32))

    status, _ = HkdfGuardNative.encrypt(service, str(path), AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(41))

    assert status == NativeStatus.FILE_PLAINTEXT_KEY


def test_a_key_file_outside_the_key_file_roots_is_not_opened(service: str, tmp_path: Path) -> None:
    with outside_key_roots_directory(tmp_path) as outside:
        # A genuine key file, trusted in every other way: only its location is wrong.
        path = write_key_file(outside / "outside.key", new_payload(service))

        status, _ = HkdfGuardNative.encrypt(service, str(path), AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(41))
        assert status == NativeStatus.FILE_OUTSIDE_ROOTS

        if sys.platform.startswith("linux"):  # protected-secret files are Linux only
            status, _ = HkdfGuardNative.open_secret_file(str(path), bytearray(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH))
            assert status == NativeStatus.FILE_OUTSIDE_ROOTS


def test_too_small_a_value_buffer_reports_the_size_to_retry_with(service: str, directory: Path) -> None:
    key_file = shared_fresh_key_file(service, AeadAlgorithm.AES_256_GCM)

    status, needed = HkdfGuardNative.encrypt(service, key_file, AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(10))

    assert status == NativeStatus.BUFFER_TOO_SMALL
    assert needed == HkdfGuardNative.aead_value_length(1) + 1


# --- Wrapped keys held in memory (ADR-0005) ---------------------------------------------------------


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_a_wrapped_key_round_trips_and_still_works_after_release(wrapped_service: str, algorithm: AeadAlgorithm) -> None:
    payload = new_payload(wrapped_service)
    plaintext = os.urandom(64)
    try:
        value = encrypt_wrapped(wrapped_service, payload, algorithm, b"purpose", plaintext)
        assert decrypt_wrapped(wrapped_service, payload, algorithm, b"purpose", value) == plaintext

        # Release ends the session, not the key: the next call reveals it again.
        assert HkdfGuardNative.release_wrapped_key(wrapped_service, payload) == NativeStatus.OK
        assert HkdfGuardNative.release_wrapped_key(wrapped_service, payload) == NativeStatus.OK  # twice is fine
        assert decrypt_wrapped(wrapped_service, payload, algorithm, b"purpose", value) == plaintext
    finally:
        HkdfGuardNative.release_wrapped_key(wrapped_service, payload)


def test_a_wrapped_key_and_a_key_file_holding_it_read_each_others_values(wrapped_service: str, directory: Path) -> None:
    payload = new_payload(wrapped_service)
    key_file = str(write_key_file(directory / "same-dek.key", payload))  # its session counts against max_sessions (see shared_key_file)
    algorithm = AeadAlgorithm.CHACHA20_POLY1305
    try:
        from_file = encrypt(wrapped_service, key_file, algorithm, b"p", b"one")
        from_memory = encrypt_wrapped(wrapped_service, payload, algorithm, b"p", b"two")

        assert decrypt_wrapped(wrapped_service, payload, algorithm, b"p", from_file) == b"one"
        assert decrypt(wrapped_service, key_file, algorithm, b"p", from_memory) == b"two"
    finally:
        HkdfGuardNative.release_wrapped_key(wrapped_service, payload)


def test_two_wrapped_keys_do_not_read_each_others_values(wrapped_service: str) -> None:
    first, second = new_payload(wrapped_service), new_payload(wrapped_service)
    try:
        value = encrypt_wrapped(wrapped_service, first, AeadAlgorithm.AES_256_GCM, b"", b"secret")
        plaintext = bytearray(b"\xaa" * 16)

        status, _ = HkdfGuardNative.decrypt_wrapped(wrapped_service, second, AeadAlgorithm.AES_256_GCM, b"", value, plaintext)

        assert status == NativeStatus.CIPHERTEXT_AUTH_FAILED
        assert plaintext == bytearray(16)
    finally:
        HkdfGuardNative.release_wrapped_key(wrapped_service, first)
        HkdfGuardNative.release_wrapped_key(wrapped_service, second)


def test_a_payload_with_an_altered_tag_fails_authentication(wrapped_service: str) -> None:
    payload = bytearray(new_payload(wrapped_service))
    if sys.platform == "darwin":
        payload[-1] ^= 0x01  # macOS: the fingerprint leads and the tag ends the payload
    else:
        payload[-(PAYLOAD_FINGERPRINT_LENGTH + 1)] ^= 0x01

    status, _ = HkdfGuardNative.encrypt_wrapped(wrapped_service, payload, AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(41))

    assert status == NativeStatus.PAYLOAD_AUTH_FAILED


def test_a_payload_with_an_altered_fingerprint_names_another_kek(wrapped_service: str) -> None:
    payload = bytearray(new_payload(wrapped_service))
    if sys.platform == "darwin":
        payload[0] ^= 0x01
    else:
        payload[-1] ^= 0x01

    status, _ = HkdfGuardNative.encrypt_wrapped(wrapped_service, payload, AeadAlgorithm.AES_256_GCM, b"", b"x", bytearray(41))

    assert status == NativeStatus.KEK_FINGERPRINT_MISMATCH


# --- Protected-secret files (Linux) ----------------------------------------------------------------

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Protected-secret files are Linux only.")


@linux_only
def test_a_missing_protected_secret_file_is_reported_by_the_library(service: str, directory: Path) -> None:
    status, _ = HkdfGuardNative.open_secret_file(str(directory / "missing.secret"), bytearray(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH))
    assert status == NativeStatus.FILE_NOT_FOUND


@linux_only
def test_a_key_file_is_not_a_protected_secret_file(service: str, directory: Path) -> None:
    key_file = new_key_file(service, directory)

    status, _ = HkdfGuardNative.open_secret_file(key_file, bytearray(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH))

    assert status in {NativeStatus.FILE_TOO_SHORT, NativeStatus.FILE_MALFORMED}, repr(status)


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="The Linux library exports the protected-secret functions.")
def test_elsewhere_the_secret_functions_answer_not_supported_without_a_native_call(service: str) -> None:
    secret = bytearray(b"\xaa" * HkdfGuardNative.SECRET_MAX_LENGTH)
    assert HkdfGuardNative.open_secret_file("/nowhere", bytearray(8)) == (NativeStatus.NOT_SUPPORTED, 0)
    assert HkdfGuardNative.unwrap_secret(service, "name", b"wrapped", secret) == (NativeStatus.NOT_SUPPORTED, 0)
