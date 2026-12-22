"""Builds a key ring from key files and ephemeral keys."""

from __future__ import annotations

import logging
import os
from datetime import timedelta
from typing import Final, Self

from hkdfguard.abstractions import (
    AeadAlgorithm,
    CryptoProvider,
    CryptoProviderFactory,
    EncryptedFormatProvider,
    EphemeralKeyStorage,
    KeyVersions,
    ServiceNames,
)
from hkdfguard.dataencryptionkey._format import DefaultFormatProvider
from hkdfguard.dataencryptionkey._ring import DataEncryptionKey, KeyRing

_DEFAULT_LOGGER: Final = logging.getLogger("hkdfguard.dataencryptionkey")


def _require_algorithm(algorithm: AeadAlgorithm | int, param_name: str) -> AeadAlgorithm:
    """:raises ValueError: ``algorithm`` is not an AeadAlgorithm"""
    if isinstance(algorithm, bool) or algorithm not in set(AeadAlgorithm):
        raise ValueError(f"{param_name} must be an AeadAlgorithm; it is {algorithm!r}.")
    return AeadAlgorithm(algorithm)


class KeyRingBuilder:
    """Builds a :class:`KeyRing` from key files and/or ephemeral keys. Every key's
    :class:`CryptoProvider` comes from the :class:`CryptoProviderFactory`: ``open_key_file`` once per
    key file, with the service name and the file's full path, and once per ephemeral version
    ``create_ephemeral`` - or ``create_native_ephemeral``, with :attr:`EphemeralKeyStorage.NATIVE`.
    Only the native library reads key files: this class passes each path through
    :func:`os.path.abspath` and does nothing else with it. Every provider is wrapped in a
    :class:`DataEncryptionKey` owned by the ring.

    Each key has one algorithm: the ring's default (:meth:`with_algorithm`, AES-256-GCM unless set)
    or the one given for it to :meth:`with_key_file` or :meth:`with_ephemeral_key`. A value's key
    version therefore decides its algorithm; switching algorithms means a new version.

    Key files are rotated by deployment: each release brings its own, at higher versions. Ephemeral
    keys are rotated here: a ring with any ephemeral key adds a fresh one as its current version every
    :attr:`ephemeral_key_rotation_interval` (24 hours unless configured otherwise). Each rotation
    lands above whatever is current, so while rotation is on, build refuses a key file registered
    above every ephemeral version: the first rotation would replace it as the current version. How
    long a key file may encrypt is the native policy's to say (``[payloads] encrypt_max_age_seconds``).

    An ephemeral key that can no longer encrypt (its budget, or the native policy's age limit) makes
    the ring rotate early, with or without scheduled rotation; see :class:`KeyRing`.
    """

    DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL: Final = timedelta(hours=24)
    MIN_EPHEMERAL_KEY_ROTATION_INTERVAL: Final = timedelta(hours=1)
    """A native ephemeral key is generated through the KEK, so rotating faster than this buys no
    security and only loads the KEK."""
    MAX_EPHEMERAL_KEY_ROTATION_INTERVAL: Final = timedelta(milliseconds=0xFFFFFFFF - 1)
    """About 49.7 days, as on every port."""
    DEFAULT_EPHEMERAL_KEY_RETENTION: Final = timedelta(hours=24)
    MIN_EPHEMERAL_KEY_RETENTION: Final = timedelta(minutes=1)

    def __init__(self) -> None:
        self._key_files: dict[int, tuple[str, AeadAlgorithm | None]] = {}
        self._ephemeral_keys: list[tuple[int, AeadAlgorithm | None]] = []
        self._factory: CryptoProviderFactory | None = None
        self._format_provider: EncryptedFormatProvider = DefaultFormatProvider()
        self._logger: logging.Logger | None = None
        self.service_name: str | None = None
        """The service whose KEK the ring's key files (and native ephemeral keys) are wrapped under;
        required with any key file, and with native ephemeral keys."""
        self.algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM
        """The ring's default algorithm: every key registered without one of its own uses it."""
        self.ephemeral_key_storage: EphemeralKeyStorage = EphemeralKeyStorage.MANAGED
        """Where the ring's ephemeral keys live - those registered and those rotation creates."""
        self.ephemeral_key_rotation_interval: timedelta | None = self.DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL
        """How often a ring with ephemeral keys adds a fresh one; ``None`` only after turning rotation off."""
        self.ephemeral_key_retention: timedelta = self.DEFAULT_EPHEMERAL_KEY_RETENTION
        """How long a superseded ephemeral key stays registered for decryption."""

    def with_algorithm(self, algorithm: AeadAlgorithm) -> Self:
        """Sets the ring's default algorithm, used by every key registered without one of its own.

        :raises ValueError: ``algorithm`` is not an AeadAlgorithm
        """
        self.algorithm = _require_algorithm(algorithm, "algorithm")
        return self

    def with_ephemeral_key_storage(self, storage: EphemeralKeyStorage) -> Self:
        """Sets where the ring's ephemeral keys live. ``MANAGED``: a random DEK in this process's
        memory, protected only by the process's memory. ``NATIVE``: a DEK the native library
        generates and wraps under the service's KEK, which never enters this process; it needs
        :meth:`with_service_name`, a factory that supports it, and a KEK for the service on the host.
        There is no fallback from one to the other.

        :raises ValueError: ``storage`` is not an EphemeralKeyStorage
        """
        if isinstance(storage, bool) or storage not in set(EphemeralKeyStorage):
            raise ValueError(f"storage must be an EphemeralKeyStorage; it is {storage!r}.")
        self.ephemeral_key_storage = EphemeralKeyStorage(storage)
        return self

    def with_ephemeral_key_rotation(self, interval: timedelta) -> Self:
        """:raises ValueError: ``interval`` is outside the minimum to maximum range"""
        if not self.MIN_EPHEMERAL_KEY_ROTATION_INTERVAL <= interval <= self.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL:
            raise ValueError(f"The ephemeral key rotation interval must be between {self.MIN_EPHEMERAL_KEY_ROTATION_INTERVAL} and "
                             f"{self.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL}; it is {interval}.")
        self.ephemeral_key_rotation_interval = interval
        return self

    def without_ephemeral_key_rotation(self) -> Self:
        """The startup ephemeral key stays current until the process restarts. Also lets a key file be
        registered above every ephemeral version, which build otherwise refuses."""
        self.ephemeral_key_rotation_interval = None
        return self

    def _with_ephemeral_key_rotation_for_testing(self, interval: timedelta) -> Self:
        self.ephemeral_key_rotation_interval = interval
        return self

    def with_ephemeral_key_retention(self, retention: timedelta) -> Self:
        """:raises ValueError: ``retention`` is below the one-minute minimum"""
        if retention < self.MIN_EPHEMERAL_KEY_RETENTION:
            raise ValueError(f"The ephemeral key retention must be at least {self.MIN_EPHEMERAL_KEY_RETENTION}; it is {retention}.")
        self.ephemeral_key_retention = retention
        return self

    def _with_ephemeral_key_retention_for_testing(self, retention: timedelta) -> Self:
        self.ephemeral_key_retention = retention
        return self

    def with_logger(self, logger: logging.Logger | None) -> Self:
        """Receives an info entry per rotation, early rotation and retirement, and an error per failed
        one; ``None`` for the ``hkdfguard.dataencryptionkey`` logger."""
        self._logger = logger
        return self

    def with_service_name(self, service_name: str) -> Self:
        """The service name identifying this ring's KEK to the native library. Required when any key
        file is registered, and with native ephemeral keys.

        :raises TypeError: ``service_name`` is ``None``
        :raises ValueError: ``service_name`` breaks a ServiceNames rule"""
        ServiceNames.require_valid(service_name, "service_name")
        self.service_name = service_name
        return self

    def with_crypto_provider_factory(self, factory: CryptoProviderFactory) -> Self:
        """The factory build uses to create each key's provider: ``hkdfguard.native``'s
        ``NativeCryptoProviderFactory``, or :class:`~hkdfguard.cryptoprovider.managed.ManagedCryptoProviderFactory`
        for a ring of ephemeral keys alone."""
        self._factory = factory
        return self

    def with_format_provider(self, format_provider: EncryptedFormatProvider) -> Self:
        if format_provider is None:
            raise TypeError("format_provider must not be None.")
        self._format_provider = format_provider
        return self

    def with_key_file(self, version: int, path: str | os.PathLike[str], algorithm: AeadAlgorithm | None = None) -> Self:
        """Registers a version whose DEK the native library opens from ``path`` at build. The path is
        passed through :func:`os.path.abspath` and handed to the factory; Python never reads the file.

        :param algorithm: the key's algorithm; ``None`` takes the ring's default (:attr:`algorithm`).
            Every value under this version is encrypted and decrypted with it.
        :raises ValueError: ``version`` is outside the signed 32-bit range, a key file is already
            registered for it, or ``algorithm`` is not an AeadAlgorithm
        """
        KeyVersions.require_valid(version)
        given = None if algorithm is None else _require_algorithm(algorithm, "algorithm")
        if version in self._key_files:
            raise ValueError(f"A key file is already registered for version {version}.")
        self._key_files[version] = (os.fspath(path), given)
        return self

    def with_ephemeral_key(self, version: int, algorithm: AeadAlgorithm | None = None) -> Self:
        """Registers a version whose DEK is generated at build time (see
        :meth:`with_ephemeral_key_storage`) and never written to disk.

        :param algorithm: the key's algorithm; ``None`` takes the ring's default (:attr:`algorithm`).
            A rotation that replaces this version keeps it.
        :raises ValueError: ``version`` is outside the signed 32-bit range, or ``algorithm`` is not an
            AeadAlgorithm
        """
        KeyVersions.require_valid(version)
        given = None if algorithm is None else _require_algorithm(algorithm, "algorithm")
        self._ephemeral_keys.append((version, given))
        return self

    def _resolve_key_files(self) -> list[tuple[int, str, AeadAlgorithm]]:
        """Each key file's version, full path and algorithm, in version order. abspath works on the
        string alone; nothing else is done with the path. One DEK under two version numbers would be
        one key counted twice, so the same file at two versions is refused. This catches a
        configuration mistake, by the full path as given: it can't see that a hard link, a copy, or
        (on macOS) another case names the same DEK, since only the native library looks at key files.
        Symbolic links the native library refuses.

        :raises RuntimeError: one key file is registered at two versions
        """
        key_files: list[tuple[int, str, AeadAlgorithm]] = []
        versions_by_path: dict[str, int] = {}
        for version in sorted(self._key_files):
            path, algorithm = self._key_files[version]
            full_path = os.path.abspath(path)
            seen = os.path.normcase(full_path)
            if seen in versions_by_path:
                raise RuntimeError(f"Key file '{full_path}' is registered at versions {versions_by_path[seen]} and {version}; "
                                   "each key file holds one DEK and belongs at one version.")
            versions_by_path[seen] = version
            key_files.append((version, full_path, algorithm if algorithm is not None else self.algorithm))
        return key_files

    def build(self) -> KeyRing:
        """Opens each registered key file and mints each registered ephemeral key through the factory,
        and returns a populated ring. If anything fails partway, every provider created so far is closed.

        Each key file's path is made absolute (:func:`os.path.abspath`, on the string alone); one key
        file registered at two versions is refused, by that full path as given - only the native
        library looks at key files, so a hard link, a copy, or another spelling of the same file is
        not caught here.

        :raises RuntimeError: no factory or no keys were configured; a key file or native ephemeral
            key is registered without a service name; one key file is registered at two versions; or
            rotation is on and a key file is registered above every ephemeral version
        :raises PlatformNotSupportedError: the factory can't create the keys asked for: a key file or
            a native ephemeral key from a factory without a native library
        """
        if self._factory is None:
            raise RuntimeError("A crypto provider factory is required - call with_crypto_provider_factory first.")
        if not self._key_files and not self._ephemeral_keys:
            raise RuntimeError("At least one key file or ephemeral key is required - call with_key_file or with_ephemeral_key first.")
        if self._key_files and self.service_name is None:
            raise RuntimeError("A service name is required with key files - call with_service_name first.")
        native_ephemeral = self.ephemeral_key_storage == EphemeralKeyStorage.NATIVE
        if native_ephemeral and self._ephemeral_keys and self.service_name is None:
            raise RuntimeError("A service name is required with native ephemeral keys - call with_service_name first.")

        key_files = self._resolve_key_files()

        if self._key_files and self._ephemeral_keys and self.ephemeral_key_rotation_interval is not None:
            # Rotation adds each key at the current version + 1, so the first one would supersede a key
            # file above every ephemeral version, and everything encrypted after it would be lost on restart.
            highest_key_file = max(self._key_files)
            if highest_key_file > max(version for version, _ in self._ephemeral_keys):
                raise RuntimeError(f"Key file version {highest_key_file} is above every ephemeral version, so the first scheduled rotation "
                                   "would supersede it as the current version and new values would be encrypted under a key that does not "
                                   "survive a restart. Register the ephemeral key at a version above every key file, or call "
                                   "without_ephemeral_key_rotation().")

        factory, service_name = self._factory, self.service_name
        logger = self._logger if self._logger is not None else _DEFAULT_LOGGER
        ring = KeyRing(self._format_provider)
        try:
            for version, full_path, algorithm in key_files:
                assert service_name is not None
                _add_owned(ring, version, factory.open_key_file(service_name, full_path, algorithm))

            if not self._ephemeral_keys:
                return ring

            # Every ephemeral key, at build and at each rotation, is made here.
            def create_ephemeral_key(algorithm: AeadAlgorithm) -> DataEncryptionKey:
                if native_ephemeral:
                    assert service_name is not None
                    return DataEncryptionKey(factory.create_native_ephemeral(service_name, algorithm))
                return DataEncryptionKey(factory.create_ephemeral(algorithm))

            ring._configure_ephemeral_key_creation(create_ephemeral_key, logger)
            for version, given in self._ephemeral_keys:
                key = create_ephemeral_key(given if given is not None else self.algorithm)
                _add_owned_key(ring, version, key)
                ring._track_ephemeral_key(version, key)

            # Retention applies with or without the schedule: an early rotation supersedes keys too.
            ring._configure_ephemeral_key_retention(self.ephemeral_key_retention, [version for version, _ in self._ephemeral_keys])
            if self.ephemeral_key_rotation_interval is not None:
                ring._start_ephemeral_key_rotation(self.ephemeral_key_rotation_interval)
            return ring
        except BaseException:
            ring.close()
            raise


def _add_owned(ring: KeyRing, version: int, provider: CryptoProvider) -> None:
    _add_owned_key(ring, version, DataEncryptionKey(provider))


def _add_owned_key(ring: KeyRing, version: int, key: DataEncryptionKey) -> None:
    try:
        ring.add(version, key)
    except BaseException:
        key.close()
        raise
