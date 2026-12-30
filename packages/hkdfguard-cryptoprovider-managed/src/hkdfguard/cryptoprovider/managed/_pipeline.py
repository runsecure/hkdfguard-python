"""The pipeline data protector."""

from __future__ import annotations

import threading
from collections.abc import Buffer

from hkdfguard import abstractions
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    ArrayUtility,
    AsyncBinaryDestination,
    BinaryDestination,
    EncryptedFormatProvider,
    KeyNotFoundError,
    KeyVersions,
    ObjectClosedError,
    ProtectedConfigurationPurpose,
    Utf8,
    WritableBuffer,
)
from hkdfguard.abstractions._streams import drain_all, write_all
from hkdfguard.cryptoprovider.managed._in_memory import open_value, seal
from hkdfguard.cryptoprovider.managed._random import random_key
from hkdfguard.cryptoprovider.managed._session import KEY_LENGTH, AeadCryptoSession, EncryptionBudget, create_session
from hkdfguard.diagnostics import AttributeNames, HkdfGuardTelemetry, SpanNames

_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_PAD = ord("=")


def _base64_into(data: bytearray) -> bytearray:
    """Standard padded base64 of ``data``, built directly into a ``bytearray`` - the library codecs
    return an immutable ``bytes`` that could never be zeroed. Only byte-sized values are ever
    computed: CPython caches those, whereas a wider integer would be a freed, unzeroed heap copy."""
    output = bytearray((len(data) + 2) // 3 * 4)
    position = 0
    for i in range(0, len(data), 3):
        count = min(3, len(data) - i)
        b0 = data[i]
        b1 = data[i + 1] if count > 1 else 0
        b2 = data[i + 2] if count > 2 else 0
        output[position] = _BASE64_ALPHABET[b0 >> 2]
        output[position + 1] = _BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]
        output[position + 2] = _BASE64_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)] if count > 1 else _PAD
        output[position + 3] = _BASE64_ALPHABET[b2 & 0x3F] if count > 2 else _PAD
        position += 4
    return output


def _utf8_view(plaintext: object) -> memoryview:
    """``plaintext``'s bytes, as a flat view.

    :raises TypeError: ``plaintext`` isn't a buffer
    """
    if not isinstance(plaintext, Buffer):
        raise TypeError("plaintext must be a str or a buffer of UTF-8 bytes.")
    return memoryview(plaintext).cast("B")


def _code_points(view: memoryview | None) -> int:
    # What len() would give for the str these UTF-8 bytes decode to: every byte but a continuation byte.
    return 0 if view is None else sum(1 for b in view if b & 0xC0 != 0x80)


def _copy_utf8(view: memoryview | None) -> bytearray:
    """A copy of ``view``'s bytes of the protector's own, which the session zeroes as it encrypts.

    :raises ValueError: they aren't well-formed UTF-8
    """
    if view is None or not Utf8.is_valid(view):
        raise ValueError("The plaintext isn't well-formed UTF-8: the pipeline protector encrypts text.")
    return bytearray(view)


class PipelineDataProtector(abstractions.PipelineDataProtector):
    """The pipeline's :class:`~hkdfguard.abstractions.PipelineDataProtector`: generates one random
    32-byte DEK in memory and uses it with :attr:`algorithm` alone, through a single managed session,
    for its whole lifetime - no key wrapper, no key ring, no refresh. For ChaCha20-Poly1305 the session
    holds ``K_chacha``, derived from the DEK; the protector keeps the DEK itself, to deliver it. Each
    encrypt/decrypt binds the secret identifier as AAD (via :class:`ProtectedConfigurationPurpose`);
    values are formatted via the given provider and stamped with ``key_version``.

    **The DEK exists in memory only, and is persisted only on the host.** No public API accepts one:
    every protector generates its own, so no DEK is shared by two pipeline runs or two protectors. It
    leaves the process only through :meth:`write_dek`, :meth:`write_dek_async` or
    :meth:`get_key_as_base64`, to the ``hkdfguard`` CLI - ``hkdfguard wrap -kf <path> -sn <service>
    --dek-stdin`` on the host, or ``hkdfguard seal-dek ... --dek-stdin`` in the pipeline for signed
    delivery. It must never be written to a secret store, a pipeline variable, an artifact, a cache or
    a log. These hand over the DEK, never ``K_chacha``: the host derives ``K_chacha`` itself.

    The host must register the resulting key file at ``key_version`` with the same ``algorithm`` - its
    ``KeyFiles`` entry (``version``, ``path``, ``algorithm``) - and the pipeline should emit that entry
    alongside the DEK, since neither the key file nor an envelope records the algorithm.

    close zeroes the DEK, the session's key and the DEK's base64 form; any use afterwards raises
    :class:`ObjectClosedError`. An encrypt or decrypt already running on another thread completes,
    and the key it uses is zeroed as it finishes."""

    def __init__(self, format_provider: EncryptedFormatProvider, key_version: int,
                 algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM) -> None:
        """:param format_provider: formats/parses the protected values, e.g. DefaultFormatProvider
        :param key_version: the version stamped on every value - the version the host registers this
            DEK's key file under: a signed 32-bit integer, or no host could read the values
        :param algorithm: the AEAD every value is sealed with - the algorithm the host registers the
            key file with
        :raises TypeError: ``format_provider`` is ``None``, or ``key_version`` isn't an int
        :raises ValueError: ``key_version`` is outside the signed 32-bit range, or ``algorithm`` isn't
            an :class:`~hkdfguard.abstractions.AeadAlgorithm`
        """
        self._start(format_provider, key_version, algorithm, random_key(KEY_LENGTH), EncryptionBudget())

    @classmethod
    def _with_dek(cls, format_provider: EncryptedFormatProvider, key_version: int, dek: bytearray,
                  algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM, budget: EncryptionBudget | None = None) -> PipelineDataProtector:
        """For this repository's tests and compatibility corpus only, never public API: a protector over
        a known ``dek``, which it owns from here on and zeroes on close."""
        protector = cls.__new__(cls)
        protector._start(format_provider, key_version, algorithm, dek, budget if budget is not None else EncryptionBudget())
        return protector

    def _start(self, format_provider: EncryptedFormatProvider, key_version: int, algorithm: AeadAlgorithm,
               dek: bytearray, budget: EncryptionBudget) -> None:
        try:
            if format_provider is None:
                raise TypeError("format_provider must not be None.")
            KeyVersions.require_valid(key_version, "key_version")
            if not isinstance(algorithm, AeadAlgorithm):
                raise ValueError(f"{algorithm!r} is not a supported AEAD algorithm.")
            # An AES-256-GCM session is keyed with the DEK itself, so shares its buffer; a
            # ChaCha20-Poly1305 session derives K_chacha from a copy, which it zeroes.
            session = create_session(algorithm, dek if algorithm == AeadAlgorithm.AES_256_GCM else bytearray(dek), budget)
        except BaseException:
            ArrayUtility.zero_memory(dek)
            raise
        self._format_provider = format_provider
        self._key_version = key_version
        self._algorithm = AeadAlgorithm(algorithm)
        self._dek = dek
        self._budget = budget
        self._session: AeadCryptoSession | None = session
        self._base64: bytearray | None = None
        self._gate = threading.Lock()

    @property
    def algorithm(self) -> AeadAlgorithm:
        """The AEAD every value is sealed with, which the host's ``KeyFiles`` entry must name."""
        return self._algorithm

    @property
    def key_version(self) -> int:
        return self._key_version

    @property
    def encryption_count(self) -> int:
        """Encryptions performed under this key so far."""
        return self._budget.count

    @property
    def _key_buffer(self) -> bytearray:
        """The DEK - for this package's tests, to check it is zeroed. Not public API."""
        return self._dek

    @property
    def _session_key(self) -> bytearray | None:
        """The session's key - the DEK under AES-256-GCM, ``K_chacha`` under ChaCha20-Poly1305 - for
        this package's tests, to check it is zeroed; ``None`` once closed. Not public API."""
        session = self._session
        return None if session is None else session._key_buffer

    @property
    def _base64_buffer(self) -> bytearray | None:
        """The base64 buffer once :meth:`get_key_as_base64` has run - for this package's tests, to
        check it is zeroed. Not public API."""
        return self._base64

    def get_key_as_base64(self) -> memoryview:
        """The DEK's base64 - never ``K_chacha`` - encoded once; every call returns a read-only view of
        the same buffer, zeroed on close."""
        with self._gate:
            self._current()
            if self._base64 is None:
                copy = bytearray(self._dek)
                try:
                    self._base64 = _base64_into(copy)
                finally:
                    ArrayUtility.zero_memory(copy)
            return memoryview(self._base64).toreadonly()

    def write_dek(self, destination: BinaryDestination) -> None:
        """Writes the DEK's base64 - never ``K_chacha`` - with no line ending, as ``hkdfguard wrap
        --dek-stdin`` and ``hkdfguard seal-dek --dek-stdin`` read it. Encoded afresh, straight from a copy of the DEK into a ``bytearray`` of its own - never
        through a ``str``, nor the buffer :meth:`get_key_as_base64` returns - which is zeroed once
        the write and flush return or raise. Written whole: a raw pipe's
        short write is continued (:func:`~hkdfguard.abstractions._streams.write_all`). What ``destination`` buffers is its own (see
        :class:`~hkdfguard.abstractions.BinaryDestination`).

        :raises TypeError: ``destination`` is ``None``
        :raises ObjectClosedError: the protector has been closed; nothing is written
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        ascii_key = self._encode_key()
        try:
            write_all(destination, ascii_key)
            destination.flush()
        finally:
            ArrayUtility.zero_memory(ascii_key)

    async def write_dek_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_dek`, drained rather than flushed. The ``bytearray`` is zeroed once the
        stream's transport has handed every byte on (not just once ``drain`` returns, which may leave
        it queued), or the drain fails or is cancelled.

        :raises TypeError: ``destination`` is ``None``
        :raises ObjectClosedError: the protector has been closed; nothing is written
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        ascii_key = self._encode_key()
        try:
            destination.write(ascii_key)
            await drain_all(destination)
        finally:
            ArrayUtility.zero_memory(ascii_key)

    def _encode_key(self) -> bytearray:
        # The DEK's base64 in a bytearray the caller zeroes; the copy it is encoded from is zeroed here.
        with self._gate:
            self._current()
            copy = bytearray(self._dek)
            try:
                return _base64_into(copy)
            finally:
                ArrayUtility.zero_memory(copy)

    def encrypt(self, plaintext: str | Buffer, secret_identifier: str) -> str:
        """A ``str`` is encoded into a bytearray; a buffer's bytes are checked to be well-formed
        UTF-8 where they lie - never decoded into a ``str`` - and copied into one. That bytearray is
        what is encrypted, and it is zeroed once encrypted, as it is if the encryption fails: the
        caller's buffer is only read.

        :raises TypeError: ``plaintext`` is neither a ``str`` nor a buffer
        :raises ValueError: ``secret_identifier`` is empty or not valid UTF-16, a ``str``
            ``plaintext`` holds an unpaired surrogate, or a buffer isn't well-formed UTF-8
        :raises ObjectClosedError: the protector has been closed
        """
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.PROTECTOR_ENCRYPT, lambda: [secret_identifier]) as span:
            text = plaintext if isinstance(plaintext, str) else None
            source = None if text is not None else _utf8_view(plaintext)
            if telemetry.sensitive_logging_enabled:
                length = len(text) if text is not None else _code_points(source)
                telemetry.log_sensitive_operation(span, SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                                                  {AttributeNames.NAME: str(secret_identifier), AttributeNames.PLAINTEXT_LENGTH: length})

            session = self._current()
            aad = ProtectedConfigurationPurpose.aad_for(secret_identifier)
            plaintext_bytes = Utf8.encode(text) if text is not None else _copy_utf8(source)
            try:
                value = bytearray(AeadValue.get_length(len(plaintext_bytes)))
                written = seal(session, plaintext_bytes, aad, value)
                if written is None:
                    raise ObjectClosedError("This pipeline data protector has been closed.")
                return self._format_provider.format(self._key_version, memoryview(value)[:written])
            finally:
                ArrayUtility.zero_memory(plaintext_bytes)

    def decrypt(self, encrypted: str, secret_identifier: str, result: WritableBuffer) -> int:
        """:raises KeyNotFoundError: the value was protected under a different key version"""
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.PROTECTOR_DECRYPT, lambda: [secret_identifier]) as span:
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.DataProtection.PROTECTOR_DECRYPT,
                                                  {AttributeNames.NAME: str(secret_identifier), AttributeNames.ENCRYPTED_LENGTH: len(encrypted)})

            session = self._current()
            aad = ProtectedConfigurationPurpose.aad_for(secret_identifier)
            value = self._format_provider.parse(encrypted)
            if value.key_version != self._key_version:
                raise KeyNotFoundError(f"No key is registered for version {value.key_version}.")
            written = open_value(session, value.value, aad, result)
            if written is None:
                raise ObjectClosedError("This pipeline data protector has been closed.")
            return written

    def get_max_decrypted_length(self, encrypted: str) -> int:
        return self._format_provider.get_max_decrypted_length(encrypted)

    def _current(self) -> AeadCryptoSession:
        session = self._session
        if session is None:
            raise ObjectClosedError("This pipeline data protector has been closed.")
        return session

    def close(self) -> None:
        """Closes the session, zeroing its key, and zeroes the DEK and its base64 form. Safe to call more
        than once."""
        with self._gate:
            session, self._session = self._session, None
            if session is None:
                return
            session.close()
            # An AES-256-GCM session is keyed with this very buffer, and zeroes it once no operation
            # is using it: zeroing it here would do so under one.
            if self._dek is not session._key_buffer:
                ArrayUtility.zero_memory(self._dek)
            ArrayUtility.zero_memory(self._base64)
