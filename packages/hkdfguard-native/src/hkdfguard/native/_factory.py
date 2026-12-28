"""The crypto provider factory for a host with the native HkdfGuard library installed."""

from __future__ import annotations

import logging
import ntpath
import sys
import threading

from hkdfguard.abstractions import (
    AeadAlgorithm,
    ArrayUtility,
    CryptographicError,
    CryptoProvider,
    CryptoProviderFactory,
    PlatformNotSupportedError,
    ServiceNames,
)
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.native._aead import INSTALLED, NativeAead
from hkdfguard.native._errors import NativeKeyIdentity, Phase, map_status
from hkdfguard.native._provider import NativeCryptoProvider
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus

# (service, key file path) -> the algorithm it was first opened with, for the life of the process:
# one DEK, one algorithm (native-integration-v1 §7.2).
_algorithm_by_key_file: dict[str, AeadAlgorithm] = {}
_algorithm_lock = threading.Lock()


class NativeCryptoProviderFactory(CryptoProviderFactory):
    """The :class:`~hkdfguard.abstractions.CryptoProviderFactory` for a host with the native HkdfGuard
    library installed: key files and native ephemeral keys open in the library's protected memory,
    and managed ephemeral keys come from ``hkdfguard-cryptoprovider-managed``. Pass it to
    ``KeyRingBuilder.with_crypto_provider_factory``.

    Only the native library reads key files (native-integration-v1 D13): this class hands it the path
    and never touches the file. Each key is opened with a probe that runs every check a first call
    would, so a bad key fails the ring's ``build`` rather than its first encrypt.

    One DEK has one algorithm (§7.2). Within a process, this factory remembers the algorithm each
    (service, key file) was first opened with, for the life of the process, and refuses to open it
    under the other. The guard is for configuration mistakes, and compares the key file path as given
    (ignoring case on Windows only). It never looks at the file - only the native library does - so
    it can't tell that two paths name one file: a hard link, a copy, or on macOS a spelling in other
    case. Symbolic links, junctions and short names are the native library's to refuse, and it does.
    Opening one DEK under both algorithms is no cryptographic break: each algorithm's key is derived
    from the DEK separately.
    """

    def __init__(self, logger: logging.Logger | None = None) -> None:
        """:param logger: receives each native key's state changes (suspended, resumed, at its limits)
            and managed ephemeral keys' budget warnings"""
        self._logger = logger
        self._native: NativeAead = INSTALLED

    @classmethod
    def _with_native(cls, native: NativeAead, logger: logging.Logger | None = None) -> NativeCryptoProviderFactory:
        """Tests only: a factory over a fake native table."""
        factory = cls(logger)
        factory._native = native
        return factory

    def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """Opens the key file's native session (with the §6.2 probe) and returns a provider bound to it.

        :param service_name: the service whose KEK the key file is wrapped under
        :param key_file_path: the key file's full path; never read here
        :param algorithm: the key's one algorithm
        :raises TypeError: ``service_name`` or ``key_file_path`` is not a ``str``
        :raises ValueError: ``service_name`` breaks a ServiceNames rule; ``key_file_path`` is empty,
            contains NUL, or is not fully qualified; ``algorithm`` is not an AeadAlgorithm
        :raises PlatformNotSupportedError: the library lacks encrypt and decrypt, or can't use the algorithm
        :raises RuntimeError: this key file was opened in this process under the other algorithm
        :raises FileNotFoundError: the key file is missing
        :raises PermissionError: the key file is unreadable, untrusted, or outside the policy's key file roots
        :raises InvalidKeyFileError: the key file is not a valid key file
        :raises CryptographicError: any other refusal (§11)
        """
        ServiceNames.require_valid(service_name, "service_name")
        algorithm = _require_algorithm(algorithm)
        if not isinstance(key_file_path, str):
            raise TypeError(f"key_file_path must be a str; it is {type(key_file_path).__name__}.")
        if not key_file_path:
            raise ValueError("key_file_path must not be empty.")
        if "\0" in key_file_path:
            raise ValueError("The key file path contains NUL.")
        if not _is_fully_qualified(key_file_path):
            raise ValueError(f"The key file path '{key_file_path}' is not fully qualified.")

        self._require_capability(NativeCapabilities.AEAD, "encrypt and decrypt")

        map_key = _map_key(service_name, key_file_path)
        with _algorithm_lock:
            existing = _algorithm_by_key_file.get(map_key)
        if existing is not None and existing != algorithm:
            raise _mixed_algorithms(service_name, key_file_path, existing, algorithm)

        provider = NativeCryptoProvider._for_key_file(self._native, service_name, key_file_path, algorithm, self._logger)
        provider._open()

        with _algorithm_lock:
            existing = _algorithm_by_key_file.setdefault(map_key, algorithm)
        if existing != algorithm:
            provider.close()
            raise _mixed_algorithms(service_name, key_file_path, existing, algorithm)
        return provider

    def create_native_ephemeral(self, service_name: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """A new native ephemeral key (§8.5): a DEK the library generates and wraps under the service's
        KEK, held as its payload in this process's memory only, and probed as a key file is. Its
        session is released, and the payload zeroed, when the provider is closed.

        :raises TypeError: ``service_name`` is not a ``str``
        :raises ValueError: ``service_name`` breaks a ServiceNames rule, or ``algorithm`` is not an AeadAlgorithm
        :raises PlatformNotSupportedError: the library lacks wrapped keys (ADR-0005), or can't use the algorithm
        :raises CryptographicError: no KEK for the service, one this identity can't use, the policy's
            max_wrapped_sessions reached, or any other refusal (§11)
        """
        ServiceNames.require_valid(service_name, "service_name")
        algorithm = _require_algorithm(algorithm)
        self._require_capability(NativeCapabilities.WRAPPED, "native ephemeral keys (wrapped keys)")

        identity = NativeKeyIdentity(service_name, None, algorithm)
        buffer = bytearray(HkdfGuardNative.WRAPPED_MAX_LENGTH)
        try:
            status, written = self._native.generate_and_wrap_dek(service_name, buffer)
            if status != NativeStatus.OK:
                raise map_status(status, Phase.OPEN, identity, self._native)
            if not 0 < written <= len(buffer):
                raise CryptographicError(f"{identity}: the native library reported a payload of {written} bytes.")
            payload = bytearray(memoryview(buffer)[:written])
        finally:
            ArrayUtility.zero_memory(buffer)

        provider = NativeCryptoProvider._for_wrapped_key(self._native, service_name, payload, algorithm, self._logger)
        try:
            provider._open()
        except BaseException:
            provider.close()  # releases the session the probe may have opened, and zeroes the payload
            raise
        return provider

    def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
        """A managed in-memory key (``hkdfguard-cryptoprovider-managed``): needs no native library.

        :raises ValueError: ``algorithm`` is not an AeadAlgorithm
        """
        return InMemoryCryptoProvider.create(algorithm, self._logger)

    def _require_capability(self, capability: NativeCapabilities, what: str) -> None:
        if (self._native.capabilities & capability) != capability:
            raise PlatformNotSupportedError(
                f"The installed native HkdfGuard library does not support {what}: it is older than 0.9.4, or broken. "
                "Install hkdfguard 0.9.4 or later.")


def _require_algorithm(algorithm: object) -> AeadAlgorithm:
    if isinstance(algorithm, AeadAlgorithm):
        return algorithm
    if isinstance(algorithm, int) and not isinstance(algorithm, bool):
        try:
            return AeadAlgorithm(algorithm)
        except ValueError:
            pass
    raise ValueError(f"{algorithm!r} is not an AeadAlgorithm.")


def _is_fully_qualified(path: str, platform: str = sys.platform) -> bool:
    """Whether ``path`` names one location whatever the current directory and drive, judged on the
    string alone (D13): on Windows a drive letter and root, or a UNC or device path; elsewhere a
    leading '/'."""
    if platform != "win32":
        return path.startswith("/")
    if path.startswith(("\\\\", "//")):
        return len(path) > 2  # UNC (\\server\share) or a device path (\\?\, \\.\)
    drive, rest = ntpath.splitdrive(path)
    return len(drive) == 2 and drive[1] == ":" and rest.startswith(("\\", "/"))


def _map_key(service_name: str, key_file_path: str, platform: str = sys.platform) -> str:
    return service_name + "\0" + (key_file_path.upper() if platform == "win32" else key_file_path)


def _mixed_algorithms(service_name: str, key_file_path: str, first: AeadAlgorithm, second: AeadAlgorithm) -> RuntimeError:
    return RuntimeError(
        f"Key file '{key_file_path}' of service '{service_name}' was opened in this process with {first.name}, and can't be opened with "
        f"{second.name}: a DEK has one algorithm for its whole life.")
