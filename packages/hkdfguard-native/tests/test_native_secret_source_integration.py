"""NativeSecretSource against the installed native library (native-integration-v1 §14.4): a password
written by hkdfguard protect reads back, and is refused under another secret name or service.
Protected-secret files go beneath a key file root, as key files do; reading one opens no session.
Linux only: on macOS and Windows the source refuses to be built, pointing at the OS certificate
stores."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from hkdfguard.abstractions import CryptographicError, InvalidKeyFileError, PlatformNotSupportedError
from hkdfguard.native import NativeSecretSource
from hkdfguard.native._secret_source import _no_secrets_message
from hkdfguard_test_support import key_file_directory, native_test_service, new_key_file, other_service, protect_secret

pytestmark = pytest.mark.native

NAME = "tls-pfx-password"
PASSWORD = "correct horse battery staple - pässwörd"
LINUX = sys.platform.startswith("linux")
linux_only = pytest.mark.skipif(not LINUX, reason="Protected-secret files are Linux only.")


@pytest.fixture(scope="module")
def service() -> str:
    return native_test_service()


@pytest.fixture(scope="module")
def directory(service: str) -> Iterator[Path]:
    with key_file_directory() as directory:
        yield directory


def source(service: str, name: str, path: str) -> NativeSecretSource:
    return NativeSecretSource(service, {name: path})


def reveal(secrets: NativeSecretSource, name: str) -> bytes:
    result = bytearray(secrets.find_max_decrypted_length(name) or 0)
    return bytes(result[: secrets.decrypt(name, result)])


def test_on_macos_and_windows_the_source_points_at_the_certificate_stores(service: str) -> None:
    if LINUX:
        assert source(service, NAME, "/var/lib/hkdfguard/keys/unread.secret") is not None
        return
    with pytest.raises(PlatformNotSupportedError) as caught:
        source(service, NAME, os.path.join(tempfile.gettempdir(), "unread.secret"))
    assert str(caught.value) == _no_secrets_message(False)


@linux_only
def test_a_password_written_by_hkdfguard_protect_reads_back(service: str, directory: Path) -> None:
    secrets = source(service, NAME, protect_secret(directory, service, NAME, PASSWORD))
    assert secrets.find_max_decrypted_length(NAME) == 256
    assert reveal(secrets, NAME) == PASSWORD.encode()
    assert reveal(secrets, NAME.upper()) == PASSWORD.encode()


@linux_only
def test_under_another_secret_name_the_password_is_refused(service: str, directory: Path) -> None:
    secrets = source(service, "other-password", protect_secret(directory, service, NAME, PASSWORD))
    with pytest.raises(CryptographicError, match="wrong service or secret name"):
        secrets.decrypt("other-password", bytearray(256))


@linux_only
def test_under_another_service_the_password_is_refused(service: str, directory: Path) -> None:
    secrets = source(other_service(), NAME, protect_secret(directory, service, NAME, PASSWORD))
    with pytest.raises(CryptographicError):
        secrets.decrypt(NAME, bytearray(256))


@linux_only
def test_a_missing_file_is_reported_as_one(service: str, directory: Path) -> None:
    path = str(directory / "missing.secret")
    with pytest.raises(FileNotFoundError) as caught:
        source(service, NAME, path).decrypt(NAME, bytearray(256))
    assert caught.value.filename == path


@linux_only
def test_a_key_file_is_not_a_protected_secret_file(service: str, directory: Path) -> None:
    # A DEK payload is shorter than a secret's, or fails as one: never read as a password.
    with pytest.raises((InvalidKeyFileError, CryptographicError)):
        source(service, NAME, new_key_file(directory, service)).decrypt(NAME, bytearray(256))
