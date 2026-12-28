"""Every row of native-integration-v1 §11: the exception each native status becomes, and what it says."""

from __future__ import annotations

import pytest
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AuthenticationTagMismatchError,
    CryptographicError,
    EncryptionLimitReachedError,
    InvalidKeyFileError,
    PlatformNotSupportedError,
)
from hkdfguard.native._errors import (
    OUTSIDE_ROOTS_ADVICE,
    WINDOWS_WORKING_SET_ADVICE,
    NativeKeyIdentity,
    Phase,
    map_status,
    policy_setting,
)
from hkdfguard.native.interop import NativeStatus
from native_fake_test_support import FakeNativeAead

KEY_FILE = NativeKeyIdentity("my.service", "/etc/hkdfguard/keys/a.key", AeadAlgorithm.CHACHA20_POLY1305)
WRAPPED = NativeKeyIdentity("my.service", None, AeadAlgorithm.AES_256_GCM)
OPERATIONS = [Phase.ENCRYPT, Phase.DECRYPT]

Row = tuple[NativeStatus, Phase, type[Exception], type[Exception] | None]


def _row(status: NativeStatus, on_open: type[Exception], on_operation: type[Exception], cause_on_operation: type[Exception] | None) -> list[Row]:
    return [(status, Phase.OPEN, on_open, None), *((status, phase, on_operation, cause_on_operation) for phase in OPERATIONS)]


def _file_row(status: NativeStatus, error: type[Exception]) -> list[Row]:
    return _row(status, error, CryptographicError, error)


def _same(status: NativeStatus, error: type[Exception]) -> list[Row]:
    return _row(status, error, error, None)


ROWS: list[Row] = [
    *_file_row(NativeStatus.FILE_NOT_FOUND, FileNotFoundError),
    *_file_row(NativeStatus.FILE_ACCESS_DENIED, PermissionError),
    *_file_row(NativeStatus.FILE_UNTRUSTED, PermissionError),
    *_file_row(NativeStatus.FILE_OUTSIDE_ROOTS, PermissionError),
    *_file_row(NativeStatus.FILE_TOO_SHORT, InvalidKeyFileError),
    *_file_row(NativeStatus.FILE_TOO_LONG, InvalidKeyFileError),
    *_file_row(NativeStatus.FILE_PLAINTEXT_KEY, InvalidKeyFileError),
    *_file_row(NativeStatus.FILE_MALFORMED, InvalidKeyFileError),
    *_file_row(NativeStatus.FILE_IO, OSError),

    *_same(NativeStatus.SESSION_SUSPENDED, CryptographicError),
    *_same(NativeStatus.SESSION_LIMIT_REACHED, CryptographicError),
    *_same(NativeStatus.ENCRYPTION_LIMIT_REACHED, EncryptionLimitReachedError),
    *_same(NativeStatus.KEY_ROTATION_REQUIRED, EncryptionLimitReachedError),
    *_same(NativeStatus.PAYLOAD_EXPIRED, CryptographicError),
    *_row(NativeStatus.ALGORITHM_UNSUPPORTED, PlatformNotSupportedError, CryptographicError, None),
    *_same(NativeStatus.CIPHERTEXT_MALFORMED, CryptographicError),
    *_same(NativeStatus.CIPHERTEXT_AUTH_FAILED, AuthenticationTagMismatchError),
    *_same(NativeStatus.PAYLOAD_AUTH_FAILED, CryptographicError),
    *_same(NativeStatus.PAYLOAD_MALFORMED, CryptographicError),
    *_same(NativeStatus.PAYLOAD_UNSUPPORTED, CryptographicError),
    *_same(NativeStatus.KEK_FINGERPRINT_MISMATCH, CryptographicError),
    *_same(NativeStatus.KEK_NOT_FOUND, CryptographicError),
    *_same(NativeStatus.KEK_ACCESS_DENIED, CryptographicError),
    *_same(NativeStatus.MEMORY_PROTECTION_FAILED, CryptographicError),
    *_same(NativeStatus.NOT_SUPPORTED, PlatformNotSupportedError),
    *_same(NativeStatus.INVALID_ARGUMENT, CryptographicError),
    *_same(NativeStatus.BUFFER_TOO_SMALL, CryptographicError),
    *_same(NativeStatus.INTERNAL_ERROR, CryptographicError),
    *_same(NativeStatus.PROVIDER_UNAVAILABLE, CryptographicError),
    *_same(NativeStatus(-200), CryptographicError),  # a status this package doesn't know
]


IDS = [f"{status.name}-{phase.value}" for status, phase, _, _ in ROWS]


@pytest.mark.parametrize(("status", "phase", "expected", "cause"), ROWS, ids=IDS)
def test_each_status_becomes_its_exception(status: NativeStatus, phase: Phase, expected: type[Exception], cause: type[Exception] | None) -> None:
    error = map_status(status, phase, KEY_FILE, FakeNativeAead())

    assert type(error) is expected
    if cause is None:
        assert error.__cause__ is None
    else:
        assert type(error.__cause__) is cause
    assert "Key file '/etc/hkdfguard/keys/a.key' of service 'my.service'" in str(error)


@pytest.mark.parametrize(("status", "phase", "expected", "cause"), ROWS, ids=IDS)
def test_every_message_carries_the_librarys_description_and_the_code_except_an_authentication_failure(
        status: NativeStatus, phase: Phase, expected: type[Exception], cause: type[Exception] | None) -> None:
    message = str(map_status(status, phase, WRAPPED, FakeNativeAead()))

    assert "The native ephemeral key of service 'my.service'" in message
    if status == NativeStatus.CIPHERTEXT_AUTH_FAILED:
        assert "AES_256_GCM" in message
    else:
        assert f"described {status.name} (native status {status.name}, {int(status)})" in message


def test_a_describe_that_raises_leaves_the_code() -> None:
    message = str(map_status(NativeStatus.KEK_NOT_FOUND, Phase.OPEN, WRAPPED, FakeNativeAead(describe_raises=True)))

    assert "(native status KEK_NOT_FOUND, -17)" in message
    assert "hkdfguard provision" in message


def test_file_not_found_names_the_file() -> None:
    error = map_status(NativeStatus.FILE_NOT_FOUND, Phase.OPEN, KEY_FILE, FakeNativeAead())

    assert isinstance(error, FileNotFoundError)
    assert error.filename == KEY_FILE.key_file_path


def test_outside_roots_says_where_key_files_may_live() -> None:
    assert OUTSIDE_ROOTS_ADVICE in str(map_status(NativeStatus.FILE_OUTSIDE_ROOTS, Phase.OPEN, KEY_FILE, FakeNativeAead()))


@pytest.mark.parametrize(("platform", "key_file", "wrapped"), [
    ("linux", "[session] max_sessions", "[session] max_wrapped_sessions"),
    ("darwin", "SessionMaxSessions", "SessionMaxWrappedSessions"),
    ("win32", "SessionMaxSessions", "SessionMaxWrappedSessions"),
])
def test_the_session_limit_names_the_setting_for_the_kind_of_key(platform: str, key_file: str, wrapped: str) -> None:
    native = FakeNativeAead()
    assert key_file in str(map_status(NativeStatus.SESSION_LIMIT_REACHED, Phase.OPEN, KEY_FILE, native, platform))
    assert wrapped in str(map_status(NativeStatus.SESSION_LIMIT_REACHED, Phase.OPEN, WRAPPED, native, platform))


@pytest.mark.parametrize(("platform", "settings"), [
    ("linux", "require_locked_memory / use_secretmem"),
    ("darwin", "SessionRequireLockedMemory demand"),
    ("win32", "SessionRequireLockedMemory / SessionUseVbsEnclave"),
])
def test_memory_protection_names_the_settings_and_on_windows_only_says_to_raise_the_working_set(platform: str, settings: str) -> None:
    message = str(map_status(NativeStatus.MEMORY_PROTECTION_FAILED, Phase.OPEN, KEY_FILE, FakeNativeAead(), platform))

    assert settings in message
    assert (WINDOWS_WORKING_SET_ADVICE.strip() in message) == (platform == "win32")


@pytest.mark.parametrize(("platform", "encrypt_age", "age"), [
    ("linux", "[payloads] encrypt_max_age_seconds", "[payloads] max_age_seconds"),
    ("darwin", "PayloadEncryptMaxAgeSeconds", "PayloadMaxAgeSeconds"),
    ("win32", "PayloadEncryptMaxAgeSeconds", "PayloadMaxAgeSeconds"),
])
def test_policy_age_limits_name_their_settings(platform: str, encrypt_age: str, age: str) -> None:
    native = FakeNativeAead()
    assert encrypt_age in str(map_status(NativeStatus.KEY_ROTATION_REQUIRED, Phase.ENCRYPT, KEY_FILE, native, platform))
    assert age in str(map_status(NativeStatus.PAYLOAD_EXPIRED, Phase.DECRYPT, KEY_FILE, native, platform))


def test_policy_settings_are_spelled_as_each_platforms_policy_spells_them() -> None:
    assert policy_setting("linux", "macos", "windows", platform="linux") == "linux"
    assert policy_setting("linux", "macos", "windows", platform="darwin") == "macos"
    assert policy_setting("linux", "macos", "windows", platform="win32") == "windows"
    assert policy_setting("linux", "macos", platform="win32") == "macos"


def test_the_identity_names_each_kind_of_key() -> None:
    assert str(KEY_FILE) == "Key file '/etc/hkdfguard/keys/a.key' of service 'my.service'"
    assert str(WRAPPED) == "The native ephemeral key of service 'my.service'"
    assert str(NativeKeyIdentity.for_secret("my.service", "/etc/hkdfguard/keys/p.secret", "db")) == (
        "Protected-secret file '/etc/hkdfguard/keys/p.secret' (secret 'db') of service 'my.service'")
