"""The native calls this package makes, behind a seam the unit tests stand a fake in for."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Buffer

from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus


class NativeAead(ABC):
    """:class:`~hkdfguard.native.interop.HkdfGuardNative`'s AEAD, wrapped-key and secrets groups. An
    interface only so the unit tests can stand a fake table in for the library; the one production
    implementation, :data:`INSTALLED`, forwards each call unchanged. Each call returns
    ``(status, written)`` as HkdfGuardNative does."""

    @property
    @abstractmethod
    def capabilities(self) -> NativeCapabilities:
        """:raises NotImplementedError: no native library exists for this platform
        :raises NativeLibraryNotFoundError: the library is not installed
        :raises PermissionError: the installed library failed verification"""

    @abstractmethod
    def encrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                value: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def decrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                plaintext: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def generate_and_wrap_dek(self, service: str, payload: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def encrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        value: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def decrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        plaintext: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def release_wrapped_key(self, service: str, payload: Buffer) -> NativeStatus: ...

    @abstractmethod
    def open_secret_file(self, path: str, wrapped: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def unwrap_secret(self, service: str, secret_name: str, wrapped: Buffer, secret: Buffer) -> tuple[NativeStatus, int]: ...

    @abstractmethod
    def describe(self, status: NativeStatus) -> str | None: ...


class _InstalledNative(NativeAead):
    """The installed native library, through HkdfGuardNative. Runs in the native integration tests."""

    @property
    def capabilities(self) -> NativeCapabilities:
        return HkdfGuardNative.capabilities()

    def encrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                value: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.encrypt(service, key_file_path, algorithm, aad, plaintext, value)

    def decrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                plaintext: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.decrypt(service, key_file_path, algorithm, aad, value, plaintext)

    def generate_and_wrap_dek(self, service: str, payload: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.generate_and_wrap_dek(service, payload)

    def encrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        value: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.encrypt_wrapped(service, payload, algorithm, aad, plaintext, value)

    def decrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        plaintext: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.decrypt_wrapped(service, payload, algorithm, aad, value, plaintext)

    def release_wrapped_key(self, service: str, payload: Buffer) -> NativeStatus:
        return HkdfGuardNative.release_wrapped_key(service, payload)

    def open_secret_file(self, path: str, wrapped: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.open_secret_file(path, wrapped)

    def unwrap_secret(self, service: str, secret_name: str, wrapped: Buffer, secret: Buffer) -> tuple[NativeStatus, int]:
        return HkdfGuardNative.unwrap_secret(service, secret_name, wrapped, secret)

    def describe(self, status: NativeStatus) -> str | None:
        return HkdfGuardNative.describe(status)


INSTALLED: NativeAead = _InstalledNative()
"""The installed native library."""
