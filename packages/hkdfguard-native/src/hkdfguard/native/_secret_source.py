"""NativeSecretSource: protected-secret files, read through the native library (native-integration-v1 §10)."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from typing import Final

from hkdfguard.abstractions import ArrayUtility, CryptographicError, PlatformNotSupportedError, ProtectedReadOnlyCache, ServiceNames, WritableBuffer
from hkdfguard.native._aead import INSTALLED, NativeAead
from hkdfguard.native._errors import NativeKeyIdentity, map_secret
from hkdfguard.native._factory import _is_fully_qualified
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus

_SECRET_NAME_CHARACTERS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
_ASCII_LOWER: Final = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _no_secrets_message(is_linux: bool) -> str:
    """Why a library without the secrets group can't be used: on Linux, an old or broken install;
    elsewhere, protected secrets don't exist, and the certificate belongs in the OS store."""
    if is_linux:
        return ("The installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, or broken. "
                "Install hkdfguard 0.9.4 or later.")
    return ("Protected-secret files are Linux only. On macOS, load the certificate from the keychain (CertificateOptions.mac_os); "
            "on Windows, from the certificate store (CertificateOptions.windows). Neither needs a password.")


class NativeSecretSource(ProtectedReadOnlyCache):
    """A :class:`~hkdfguard.abstractions.ProtectedReadOnlyCache` over protected-secret files -
    passwords written by ``hkdfguard protect``, each wrapped under a service's KEK and bound to its
    secret name - for :class:`~hkdfguard.options.certificate.CertificateOptionsLoader`'s password,
    say. Only the native library reads the files, with its ownership, permission and key file root
    checks: a protected-secret file must lie beneath one of the policy's ``[key_files]`` roots, as a
    key file must.

    Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
    comes from the keychain (``CertificateOptions.mac_os``), and on Windows from the certificate store
    (``CertificateOptions.windows``); neither needs a password, so those libraries don't protect
    secrets and this class can't be constructed there::

        printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \\
            -sid tls-pfx-password --secret-stdin \\
            -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders

        passwords = NativeSecretSource("com.company.orders", {
            "tls-pfx-password": "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret"})
        loader = CertificateOptionsLoader(passwords)

    Nothing is cached: every lookup reads the file and unwraps the secret again, into a buffer
    zeroed as soon as it has been copied out, so a password protected again is picked up at the next
    load. :meth:`decrypt` writes the secret's bytes as they were protected, undecoded. Names are
    compared ignoring ASCII case, as every ProtectedReadOnlyCache compares them; the native library
    binds the exact lowercase name, which is the one given here. A name not in the map is reported
    missing: :meth:`decrypt` returns 0. The async members are the synchronous ones: the native calls
    are local.
    """

    def __init__(self, service_name: str, protected_secret_files: Mapping[str, str]) -> None:
        """:param service_name: the service whose KEK protected the secrets
        :param protected_secret_files: each secret's name, as given to ``hkdfguard protect -sid``, and
            the fully qualified path of the file it wrote. Copied: a later change to it isn't seen.
        :raises TypeError: ``protected_secret_files`` is ``None``, or a name or path isn't a ``str``
        :raises ValueError: ``service_name`` breaks a ServiceNames rule; a secret name isn't 1-64
            lowercase ASCII letters, digits, '.', '_' and '-'; or a path is empty,
            contains NUL, or isn't fully qualified
        :raises PlatformNotSupportedError: this isn't Linux, or the installed native library can't
            unwrap secrets; ``NotImplementedError`` where no native library exists for this platform
        :raises NativeLibraryNotFoundError: the native library is not installed
        """
        self._start(INSTALLED, service_name, protected_secret_files, sys.platform.startswith("linux"))

    @classmethod
    def _with_native(cls, native: NativeAead, service_name: str, protected_secret_files: Mapping[str, str],
                     is_linux: bool = True) -> NativeSecretSource:
        """Tests only: a source over a fake native table."""
        source = cls.__new__(cls)
        source._start(native, service_name, protected_secret_files, is_linux)
        return source

    def _start(self, native: NativeAead, service_name: str, protected_secret_files: Mapping[str, str], is_linux: bool) -> None:
        ServiceNames.require_valid(service_name, "service_name")
        if protected_secret_files is None:
            raise TypeError("protected_secret_files must not be None.")

        # Paths are judged by the platform the source is for: Linux's rules when is_linux (as on Linux
        # itself, where sys.platform is "linux"), this platform's otherwise.
        platform = "linux" if is_linux else sys.platform
        files: dict[str, tuple[str, str]] = {}
        for name, path in protected_secret_files.items():
            if not NativeSecretSource.is_valid_secret_name(name):
                raise ValueError(f"{name!r} isn't a secret name: 1 to {HkdfGuardNative.SECRET_NAME_MAX_LENGTH} lowercase ASCII letters, "
                                 "digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid.")
            if not isinstance(path, str):
                raise TypeError(f"The protected-secret file for '{name}' must be a str; it is {type(path).__name__}.")
            if not path or "\0" in path or not _is_fully_qualified(path, platform):
                raise ValueError(f"The protected-secret file for '{name}' must be a fully qualified path, not {path!r}.")
            files[name] = (name, path)  # valid names are already lowercase: the map's key is the exact name

        if (native.capabilities & NativeCapabilities.SECRETS) != NativeCapabilities.SECRETS:
            raise PlatformNotSupportedError(_no_secrets_message(is_linux))

        self._native = native
        self._service_name = service_name
        self._files = files
        self._secret_buffer_released: Callable[[bytearray], None] | None = None

    @staticmethod
    def is_valid_secret_name(name: object) -> bool:
        """Whether ``name`` is a secret name the native library accepts: 1 to 64 lowercase ASCII
        letters, digits, '.', '_' and '-'. Uppercase is refused, not folded, because the library
        binds the exact name into the secret's wrapping key."""
        return (isinstance(name, str) and 0 < len(name) <= HkdfGuardNative.SECRET_NAME_MAX_LENGTH
                and all(c in _SECRET_NAME_CHARACTERS for c in name))

    def find_max_decrypted_length(self, name: str) -> int | None:
        """For a known name, the longest secret the library protects (256 bytes); ``None`` for any
        other. The file isn't read."""
        return HkdfGuardNative.SECRET_MAX_LENGTH if self._lookup(name) is not None else None

    def decrypt(self, name: str, result: WritableBuffer) -> int:
        """Reads ``name``'s file and unwraps its secret into ``result``: its bytes as they were
        protected, with no decoding.

        :returns: the secret's length in bytes, or 0 if ``name`` isn't in the map
        :raises ValueError: ``result`` is smaller than the secret; it is zeroed
        :raises FileNotFoundError: the protected-secret file is missing
        :raises PermissionError: the file is unreadable, untrusted, or outside the policy's key file roots
        :raises InvalidKeyFileError: the file is not a protected-secret file
        :raises CryptographicError: wrong service or secret name, the file was altered, or any other refusal (§11)
        """
        entry = self._lookup(name)
        if entry is None:
            return 0
        secret_name, path = entry
        identity = NativeKeyIdentity.for_secret(self._service_name, path, secret_name)
        out = memoryview(result).cast("B")

        # The wrapped payload is ciphertext, not the secret; the secret goes only into this buffer.
        wrapped = bytearray(HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH)
        secret = bytearray(HkdfGuardNative.SECRET_MAX_LENGTH)
        try:
            status, wrapped_length = self._native.open_secret_file(path, wrapped)
            if status != NativeStatus.OK:
                raise map_secret(status, identity, self._native)
            if not 0 < wrapped_length <= len(wrapped):
                raise CryptographicError(f"{identity}: the native library reported a payload of {wrapped_length} bytes.")

            status, secret_length = self._native.unwrap_secret(self._service_name, secret_name, memoryview(wrapped)[:wrapped_length], secret)
            if status != NativeStatus.OK:
                raise map_secret(status, identity, self._native)
            if not 0 < secret_length <= len(secret):
                raise CryptographicError(f"{identity}: the native library reported a secret of {secret_length} bytes.")

            if secret_length > len(out):
                ArrayUtility.zero_memory(out)
                raise ValueError(f"The secret is {secret_length} bytes; result holds {len(out)}.")
            out[:secret_length] = memoryview(secret)[:secret_length]  # a view: slicing the bytearray would copy the secret
            return secret_length
        finally:
            ArrayUtility.zero_memory(secret)
            ArrayUtility.zero_memory(wrapped)
            if self._secret_buffer_released is not None:
                self._secret_buffer_released(secret)

    def _lookup(self, name: str) -> tuple[str, str] | None:
        if not isinstance(name, str):
            raise TypeError(f"name must be a str; it is {type(name).__name__}.")
        return self._files.get(name.translate(_ASCII_LOWER))
