"""The native HkdfGuard library for this operating system: the only way any HkdfGuard package calls it."""

from __future__ import annotations

from collections.abc import Buffer
from typing import Final

from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.native.interop._api import NativeCapabilities
from hkdfguard.native.interop._native import AbstractNativeLibrary, native_library
from hkdfguard.native.interop._status import NativeStatus, describe_status


class HkdfGuardNative:
    """The native HkdfGuard library for this operating system. It is loaded and verified on first use
    (see the platform loaders), and every function is called through that verified handle.

    Every method returns the native status rather than raising for a native failure; the packages
    above decide what each status means for them. Methods do raise for an argument the native header
    calls invalid (a string that isn't a ``str``, contains NUL or a lone surrogate, an output that
    overlaps an input), before any native call, and ``CryptographicError`` when a successful call
    reports writing more than the buffer it was given; the output is then zeroed. A method whose
    function group the library lacks returns :attr:`NativeStatus.NOT_SUPPORTED` without calling
    native code.

    No method copies plaintext or a secret into memory of its own: the caller owns every buffer, and
    should zero what it no longer needs. Plaintext inputs must be writable buffers or ``bytes``.

    The first call of any method may raise ``NotImplementedError`` (no native library for this
    platform), :class:`NativeLibraryNotFoundError` (not installed) or ``PermissionError`` (the
    installed library failed verification).
    """

    AEAD_OVERHEAD: Final = 28
    """HKDFGUARD_AEAD_OVERHEAD: the nonce (12 bytes) and tag (16 bytes) in every value."""
    AEAD_MAX_PLAINTEXT_LENGTH: Final = 1_610_612_705
    """HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the largest plaintext encrypt takes."""
    SECRET_MAX_LENGTH: Final = 256
    """HKDFGUARD_SECRET_MAX_LEN: the largest secret, in bytes."""
    SECRET_NAME_MAX_LENGTH: Final = 64
    """HKDFGUARD_SECRET_NAME_MAX_LEN: the longest secret name, in bytes."""
    SECRET_WRAPPED_MAX_LENGTH: Final = 510
    """HKDFGUARD_SECRET_WRAPPED_MAX_LEN: a buffer this size always holds a protected-secret file's payload."""
    WRAPPED_MAX_LENGTH: Final = 284
    """HKDFGUARD_WRAPPED_MAX_LEN: a buffer this size always holds a wrapped DEK."""
    HARDEN_REQUIRE_PROTECTED_SIGNATURE: Final = AbstractNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE
    """HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE."""

    def __init__(self) -> None:
        raise TypeError("HkdfGuardNative is not instantiable; call its static methods.")

    @staticmethod
    def aead_value_length(plaintext_length: int) -> int:
        """HKDFGUARD_AEAD_VALUE_LEN(n): the characters in the base64 value of an n-byte plaintext, not
        counting the NUL encrypt also writes. Encrypt needs this plus one byte of output.

        :raises ValueError: ``plaintext_length`` is negative or over :attr:`AEAD_MAX_PLAINTEXT_LENGTH`
        """
        if isinstance(plaintext_length, bool) or not isinstance(plaintext_length, int):
            raise TypeError("plaintext_length must be an int.")
        if not 0 <= plaintext_length <= HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH:
            raise ValueError(f"plaintext_length must be 0..{HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH}; got {plaintext_length}.")
        return 4 * ((plaintext_length + HkdfGuardNative.AEAD_OVERHEAD + 2) // 3)

    @staticmethod
    def capabilities() -> NativeCapabilities:
        """The function groups the loaded library exports. Loads and verifies it on first use."""
        return native_library().binding().capabilities

    @staticmethod
    def library_path() -> str:
        """The verified path the library was loaded from. Loads it on first use."""
        return native_library().loaded().path

    @staticmethod
    def library_version() -> tuple[int, int, int] | None:
        """The library's version (major, minor, patch), or ``None`` where the platform records none
        (Linux). Loads it on first use."""
        return native_library().loaded().version

    @staticmethod
    def encrypt(service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                value: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_encrypt: encrypts ``plaintext`` under the key file's DEK, bound to ``aad``.
        ``value`` receives the base64 value as ASCII bytes and a NUL, so needs
        :meth:`aead_value_length` + 1 bytes; on OK the count is the characters without the NUL."""
        return native_library().binding().encrypt(service, key_file_path, algorithm, aad, plaintext, value)

    @staticmethod
    def decrypt(service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                plaintext: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_decrypt: authenticates and decrypts a base64 value (ASCII bytes, no NUL) into
        ``plaintext``, which is zeroed on failure."""
        return native_library().binding().decrypt(service, key_file_path, algorithm, aad, value, plaintext)

    @staticmethod
    def generate_and_wrap_dek(service: str, payload: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_generate_and_wrap_dek: a new DEK, wrapped under the service's KEK. ``payload``
        should be :attr:`WRAPPED_MAX_LENGTH` bytes. The DEK never crosses the ABI, and the payload
        isn't secret: it opens only through the service's KEK."""
        return native_library().binding().generate_and_wrap_dek(service, payload)

    @staticmethod
    def encrypt_wrapped(service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        value: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_encrypt_wrapped: :meth:`encrypt` with the DEK in ``payload``."""
        return native_library().binding().encrypt_wrapped(service, payload, algorithm, aad, plaintext, value)

    @staticmethod
    def decrypt_wrapped(service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        plaintext: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_decrypt_wrapped: :meth:`decrypt` with the DEK in ``payload``."""
        return native_library().binding().decrypt_wrapped(service, payload, algorithm, aad, value, plaintext)

    @staticmethod
    def release_wrapped_key(service: str, payload: Buffer) -> NativeStatus:
        """hkdfguard_wrapped_key_release: ends this identity's session for ``payload`` now, wiping its
        keys, instead of at its idle timeout. OK also when there was none."""
        return native_library().binding().release_wrapped_key(service, payload)

    @staticmethod
    def open_secret_file(path: str, wrapped: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_open_secret_file: reads a protected-secret file (from ``hkdfguard protect``) with
        the native ownership and permission checks, without unwrapping it. ``wrapped`` should be
        :attr:`SECRET_WRAPPED_MAX_LENGTH` bytes."""
        return native_library().binding().open_secret_file(path, wrapped)

    @staticmethod
    def unwrap_secret(service: str, secret_name: str, wrapped: Buffer, secret: Buffer) -> tuple[NativeStatus, int]:
        """hkdfguard_unwrap_secret: recovers a protected secret, bound to its service and secret name.
        ``secret`` should be at least :attr:`SECRET_MAX_LENGTH` bytes."""
        return native_library().binding().unwrap_secret(service, secret_name, wrapped, secret)

    @staticmethod
    def describe(status: int) -> str | None:
        """What ``status`` means, with this platform's own advice where it has one; ``None`` for an unknown code."""
        return describe_status(status)
