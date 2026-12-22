"""Managed ephemeral keys: the in-memory crypto provider, its value-form codec, and the factory."""

from __future__ import annotations

import logging
import threading
from collections.abc import Buffer

from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    ArrayUtility,
    CryptoProvider,
    CryptoProviderFactory,
    ObjectClosedError,
    PlatformNotSupportedError,
    WritableBuffer,
)
from hkdfguard.cryptoprovider.managed._random import random_key
from hkdfguard.cryptoprovider.managed._session import KEY_LENGTH, AeadCryptoSession, EncryptionBudget, create_session


def seal(session: AeadCryptoSession, plaintext: WritableBuffer, aad: Buffer, value: WritableBuffer) -> int | None:
    """Encrypts ``plaintext`` into the value form in ``value``. The sealed message lives only in a
    scratch buffer, zeroed after the call. Zeroes ``plaintext`` before returning or raising, as the
    session does - except when the session was closed: then it returns ``None`` with ``plaintext``
    untouched.

    :raises ValueError: ``value`` is smaller than ``AeadValue.get_length`` of the plaintext's length
    """
    length = len(memoryview(plaintext).cast("B"))
    if len(memoryview(value).cast("B")) < AeadValue.get_length(length):
        ArrayUtility.zero_memory(plaintext)
        raise ValueError("Value buffer too small.")

    sealed = bytearray(length + AeadValue.OVERHEAD)
    try:
        written = session.try_encrypt(plaintext, sealed, aad=aad)
        if written is None:
            return None
        return AeadValue.encode(memoryview(sealed)[:written], value)
    finally:
        ArrayUtility.zero_memory(sealed)


def open_value(session: AeadCryptoSession, value: Buffer, aad: Buffer, result: WritableBuffer) -> int | None:
    """Decodes ``value`` strictly and decrypts it into ``result``; ``None`` when the session was
    closed, having done nothing.

    :raises ValueError: ``value`` isn't a canonical value, or ``result`` is too small
    :raises AuthenticationTagMismatchError: the value was altered, its AAD differs, or it was
        encrypted under another algorithm or DEK
    """
    sealed = bytearray(len(memoryview(value).cast("B")) // 4 * 3)
    try:
        # try_decode checks the value is canonical before writing anything; no separate pass.
        length = AeadValue.try_decode(value, sealed)
        if length is None:
            raise ValueError("Value malformed: not canonical base64 of a sealed message.")
        return session.try_decrypt(memoryview(sealed)[:length], result, aad=aad)
    finally:
        ArrayUtility.zero_memory(sealed)


class InMemoryCryptoProvider(CryptoProvider):
    """A managed ephemeral key: a random 32-byte DEK generated in this process's memory, with no KEK
    and no refresh, used with one :class:`~hkdfguard.abstractions.AeadAlgorithm`. It counts its
    encryptions with an :class:`EncryptionBudget` (encrypt raises
    :class:`~hkdfguard.abstractions.EncryptionLimitReachedError` past it), and zeroes the DEK - and
    ``K_chacha``, for ChaCha20-Poly1305 - on close.

    Unlike a key file's key, it is protected only by the process's memory: anything that can read
    that memory can read the DEK. Where that matters, use native ephemeral keys
    (``EphemeralKeyStorage.NATIVE``), whose DEK never leaves the native library's protected memory.

    It speaks the value form (:class:`~hkdfguard.abstractions.AeadValue`): it seals into a scratch
    buffer and encodes that into the value, and on decrypt it decodes the value strictly into
    scratch before opening it. The scratch is zeroed after each call. Thread-safe.
    """

    def __init__(self, algorithm: AeadAlgorithm, dek: bytearray, budget: EncryptionBudget | None = None,
                 logger: logging.Logger | None = None) -> None:
        """Use :meth:`create`; this is for this package and its tests.

        :param dek: the 32-byte DEK; owned by this provider from here on (see ``create_session``)
        :raises ValueError: ``algorithm`` is not an AeadAlgorithm, or ``dek`` isn't a usable key
        """
        self._budget = budget if budget is not None else EncryptionBudget()
        self._session: AeadCryptoSession | None = create_session(algorithm, dek, self._budget, logger)
        self._algorithm = self._session.algorithm
        self._lock = threading.Lock()

    @classmethod
    def create(cls, algorithm: AeadAlgorithm, logger: logging.Logger | None = None) -> InMemoryCryptoProvider:
        """A provider over a fresh random DEK, for ``algorithm``.

        :param logger: receives a warning when the key nears its encryption limit
        :raises ValueError: ``algorithm`` is not an AeadAlgorithm
        """
        return cls(algorithm, random_key(KEY_LENGTH), logger=logger)

    @classmethod
    def _from_dek(cls, algorithm: AeadAlgorithm, dek: bytearray) -> InMemoryCryptoProvider:
        """Tests only: a provider over a given DEK, as a key file's provider would be - so a test can
        read what a pipeline protector wrote. Ownership of ``dek`` transfers."""
        return cls(algorithm, dek)

    @property
    def algorithm(self) -> AeadAlgorithm:
        return self._algorithm

    @property
    def encryption_count(self) -> int:
        """Encryptions performed under this key so far."""
        return self._budget.count

    @property
    def _current_session(self) -> AeadCryptoSession | None:
        """The session, for this package's tests to check its key is zeroed; ``None`` once closed."""
        return self._session

    def encrypt(self, plaintext: WritableBuffer, aad: Buffer, value: WritableBuffer) -> int:
        """:raises ObjectClosedError: this provider has been closed; ``plaintext`` is still zeroed
        :raises ValueError: ``value`` is smaller than :meth:`get_value_buffer_length`
        :raises EncryptionLimitReachedError: the key has reached its encryption limit
        """
        session = self._session
        written = None if session is None else seal(session, plaintext, aad, value)
        if written is not None:
            return written
        ArrayUtility.zero_memory(plaintext)
        raise ObjectClosedError("This in-memory crypto provider has been closed.")

    def decrypt(self, value: Buffer, aad: Buffer, result: WritableBuffer) -> int:
        """:raises ObjectClosedError: this provider has been closed
        :raises ValueError: ``value`` isn't a canonical value, or ``result`` is too small for its plaintext
        :raises AuthenticationTagMismatchError: the value was altered, its AAD differs, or it was
            encrypted under another algorithm or DEK
        """
        session = self._session
        written = None if session is None else open_value(session, value, aad, result)
        if written is not None:
            return written
        raise ObjectClosedError("This in-memory crypto provider has been closed.")

    def get_value_buffer_length(self, plaintext_length: int) -> int:
        return AeadValue.get_length(plaintext_length)

    def get_max_plaintext_length(self, value_length: int) -> int:
        return AeadValue.get_max_plaintext_length(value_length)

    def close(self) -> None:
        """Zeroes the DEK (and ``K_chacha``). Safe to call more than once."""
        with self._lock:
            session, self._session = self._session, None
        if session is not None:
            session.close()


class ManagedCryptoProviderFactory(CryptoProviderFactory):
    """A :class:`~hkdfguard.abstractions.CryptoProviderFactory` with no native library: it mints
    managed ephemeral keys (:class:`InMemoryCryptoProvider`) and nothing else. For rings of ephemeral
    keys alone, such as protected in-memory caches, on any platform. Key files and native ephemeral
    keys need the native library: use ``hkdfguard.native``'s ``NativeCryptoProviderFactory`` for
    those, which mints managed ephemeral keys too."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        """:param logger: receives a warning when a key nears its encryption limit"""
        self._logger = logger

    def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """:raises PlatformNotSupportedError: always: only the native library reads key files"""
        raise PlatformNotSupportedError(
            f"Key file '{key_file_path}' can't be opened: only the native library reads key files. "
            "Use hkdfguard.native's NativeCryptoProviderFactory.")

    def create_native_ephemeral(self, service_name: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """:raises PlatformNotSupportedError: always: native ephemeral keys need the native library"""
        raise PlatformNotSupportedError(
            "Native ephemeral keys need the native library. Use hkdfguard.native's NativeCryptoProviderFactory, "
            "or EphemeralKeyStorage.MANAGED.")

    def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
        return InMemoryCryptoProvider.create(algorithm, self._logger)
