"""One data encryption key, its encryption budget, and the AEAD operations under it: AES-256-GCM
or ChaCha20-Poly1305."""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Buffer, Callable
from typing import ClassVar, Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC, CounterLocation, Mode
from hkdfguard.abstractions import (
    AeadAlgorithm,
    ArrayUtility,
    AuthenticationTagMismatchError,
    EncryptionLimitReachedError,
    ObjectClosedError,
    WritableBuffer,
)
from hkdfguard.diagnostics import AttributeNames, EventNames, HkdfGuardLog, HkdfGuardTelemetry, SpanNames

TAG_SIZE: Final = 16
NONCE_SIZE: Final = 12
KEY_LENGTH: Final = 32


_ALGORITHM_NAMES: Final = {AeadAlgorithm.AES_256_GCM: "Aes256Gcm", AeadAlgorithm.CHACHA20_POLY1305: "ChaCha20Poly1305"}
"""The ``hkdfguard.algorithm`` attribute's values: .NET's AeadAlgorithm names, as every port writes them."""


class EncryptionBudget:
    """Counts how many times one DEK has encrypted, under either AEAD. With random 96-bit nonces, NIST
    SP 800-38D caps an AES-GCM key at 2^32 encryptions; past that the chance of a repeated nonce -
    which breaks both confidentiality and integrity for everything under the key - is no longer
    negligible. ChaCha20-Poly1305 has the same 96-bit random nonce, so the same limit applies. One
    budget is shared by every session built on the same key. Thread-safe.

    A budget belongs to the process that made it. In a forked child each process would count from the
    same point, so together they could pass the limit: :meth:`consume` refuses there. Decryption
    doesn't consume, so it still works."""

    DEFAULT_LIMIT: Final = 1 << 31
    """Hard stop: half the NIST limit, leaving headroom below it. A managed key's DEK never leaves
    its process, so this count is the whole of it; key files are counted by the native library."""

    DEFAULT_WARNING_THRESHOLD: Final = 1 << 28
    """Where a warning is raised - one eighth of the limit."""

    def __init__(self, warning_threshold: int = DEFAULT_WARNING_THRESHOLD, limit: int = DEFAULT_LIMIT) -> None:
        if limit < 1:
            raise ValueError(f"Limit must be positive; it is {limit}.")
        if warning_threshold < 1 or warning_threshold > limit:
            raise ValueError(f"Warning threshold must be between 1 and the limit; it is {warning_threshold}.")
        self.warning_threshold: Final = warning_threshold
        self.limit: Final = limit
        self._count = 0
        self._pid = os.getpid()
        self._lock = threading.Lock()

    @property
    def count(self) -> int:
        """Encryptions performed so far under this key."""
        with self._lock:
            return self._count

    def consume(self) -> bool:
        """Reserves one encryption. ``True`` exactly once, for the reservation that reaches the warning threshold.

        :raises EncryptionLimitReachedError: the limit has been reached; the key must be rotated
        :raises RuntimeError: this process was forked from the one that made the key
        """
        pid = os.getpid()
        if pid != self._pid:
            raise RuntimeError(f"This key was made in process {self._pid}, and this is {pid}, a fork of it: each process would count the key's "
                               "encryptions separately. Make keys after forking; decryption still works.")
        with self._lock:
            if self._count >= self.limit:
                raise EncryptionLimitReachedError(
                    f"This key has reached its encryption limit of {self.limit} and must be rotated; decryption still works.")
            self._count += 1
            return self._count == self.warning_threshold


_CHACHA_LABEL: Final = b"hkdfguard-aead-v1"
_CHACHA_CONTEXT: Final = b"\x02"


def derive_chacha20_poly1305_key(dek: Buffer, destination: WritableBuffer) -> None:
    """Derives ``K_chacha``, the key ChaCha20-Poly1305 uses, from a DEK into ``destination``, exactly
    as the native library does (aead-sessions-v1 §3.2): SP 800-108 HMAC-SHA256 in counter mode, label
    ``hkdfguard-aead-v1``, context ``0x02``, 32 bytes. Its input, ``[1]_32 || label || 0x00 ||
    context || [256]_32``, is the 27 bytes the native spec gives; the shared vectors' ``chachapoly_key``
    confirms it. The key is written straight into ``destination``, never into an immutable ``bytes``.

    :raises ValueError: ``dek`` or ``destination`` isn't exactly 32 bytes
    """
    source = memoryview(dek).cast("B")
    output = memoryview(destination).cast("B")
    if len(source) != KEY_LENGTH:
        raise ValueError(f"The DEK must be exactly {KEY_LENGTH} bytes.")
    if len(output) != KEY_LENGTH:
        raise ValueError(f"The destination must be exactly {KEY_LENGTH} bytes.")
    KBKDFHMAC(algorithm=hashes.SHA256(), mode=Mode.CounterMode, length=KEY_LENGTH, rlen=4, llen=4,
              location=CounterLocation.BeforeFixed, label=_CHACHA_LABEL, context=_CHACHA_CONTEXT, fixed=None).derive_into(source, output)


def create_session(algorithm: AeadAlgorithm, dek: bytearray, budget: EncryptionBudget | None = None,
                   logger: logging.Logger | None = None) -> AeadCryptoSession:
    """A session for ``algorithm`` over ``dek``, which this call takes ownership of: an AES-256-GCM
    session keeps it and zeroes it on close; a ChaCha20-Poly1305 session derives ``K_chacha`` from it
    and zeroes it before returning, so a caller that must keep the DEK (the pipeline, to deliver it)
    passes a copy.

    :raises ValueError: ``dek`` is empty, all zero, or not exactly 32 bytes; or ``algorithm`` isn't
        an :class:`~hkdfguard.abstractions.AeadAlgorithm`
    """
    if algorithm == AeadAlgorithm.AES_256_GCM:
        return AesGcmCryptoSession(dek, budget, logger)
    if algorithm == AeadAlgorithm.CHACHA20_POLY1305:
        return ChaCha20Poly1305CryptoSession.from_dek(dek, budget, logger)
    ArrayUtility.zero_memory(dek)
    raise ValueError(f"{algorithm!r} is not a supported AEAD algorithm.")


class AeadCryptoSession:
    """A managed AEAD cipher bound to one data encryption key for its whole life: AES-256-GCM
    (:class:`AesGcmCryptoSession`) or ChaCha20-Poly1305 (:class:`ChaCha20Poly1305CryptoSession`). Both
    seal into the same layout, ``nonce(12) || ciphertext || tag(16)``, with a random nonce per
    encryption. Held for a while - by an in-memory provider, or by the pipeline protector for its
    whole lifetime - then closed, zeroing the key. ``cryptography``'s cipher object keeps its own copy
    of the key, which that zeroing doesn't reach; closing releases the cipher holding it. Nothing
    here depends on that copy: the key is zeroed only once no operation is using it.

    Thread-safe: ``cryptography``'s AEAD objects keep no per-operation state between calls, so one
    instance serves concurrent operations. An operation that started before close completes under
    the key, which the last of them to finish then zeroes; one starting after close is refused, and
    close never waits. Plaintext is read from and written to
    the caller's buffers directly (``encrypt_into``/``decrypt_into``), so this code makes no
    immutable copy of it. What the cipher library does with the bytes inside a call is its own.
    """

    algorithm: ClassVar[AeadAlgorithm]
    """The one algorithm this session encrypts and decrypts with."""

    def __init__(self, key: bytearray, budget: EncryptionBudget | None, logger: logging.Logger | None,
                 cipher: Callable[[bytearray], AESGCM | ChaCha20Poly1305]) -> None:
        """:param key: the 32-byte key the cipher is built from; owned by this session from here on,
            and zeroed on close
        :raises ValueError: the key is empty, all zero, or not exactly 32 bytes"""
        name = self.algorithm.name
        if ArrayUtility.is_null_or_empty(key):
            raise ValueError(f"{name} key must not be empty or all zero.")
        if len(key) != KEY_LENGTH:
            raise ValueError(f"{name} key must be exactly {KEY_LENGTH} bytes.")

        self._key = key
        self.budget: Final = budget if budget is not None else EncryptionBudget()
        self._logger = logger
        self._aes: AESGCM | ChaCha20Poly1305 | None = cipher(key)
        # 1 while the session is open, plus one per operation in flight. close takes the 1 away;
        # whoever takes the last zeroes the key, so it is never zeroed under a cipher that might read it.
        self._references = 1
        self._lock = threading.Lock()

    @property
    def _key_buffer(self) -> bytearray:
        """The key buffer - for this package's tests, to check it is zeroed. Not public API."""
        return self._key

    @property
    def closed(self) -> bool:
        return self._aes is None

    def _enter(self) -> AESGCM | ChaCha20Poly1305 | None:
        # The cipher, for one operation that ends with _exit; None once closed.
        with self._lock:
            if self._aes is not None:
                self._references += 1
            return self._aes

    def _exit(self) -> None:
        with self._lock:
            self._references -= 1
            if self._references == 0:
                ArrayUtility.zero_memory(self._key)

    def encrypt(self, plaintext: WritableBuffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        written = self.try_encrypt(plaintext, result, aad=aad)
        if written is not None:
            return written
        ArrayUtility.zero_memory(plaintext)
        raise ObjectClosedError(f"This {self.algorithm.name} session has been closed.")

    def try_encrypt(self, plaintext: WritableBuffer, result: WritableBuffer, *, aad: Buffer = b"") -> int | None:
        """Encrypts, unless this session is closed - then returns ``None`` having touched nothing,
        so a caller holding a session retired under it can retry on the current one. Once it starts,
        it zeroes ``plaintext`` on success and on every failure.

        :returns: the number of bytes written to ``result`` (layout: nonce | ciphertext | tag)
        """
        aes = self._enter()
        if aes is None:
            return None

        telemetry = HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED
        try:
            source = memoryview(plaintext).cast("B")
            with telemetry.start_span(SpanNames.CryptoProviderManaged.ENCRYPT) as span:
                span.set_attribute(AttributeNames.ALGORITHM, _ALGORITHM_NAMES[self.algorithm])
                if telemetry.sensitive_logging_enabled:
                    telemetry.log_sensitive_operation(span, SpanNames.CryptoProviderManaged.ENCRYPT,
                                                      {AttributeNames.PLAINTEXT_LENGTH: len(source), AttributeNames.AAD_LENGTH: len(memoryview(aad))})

                output = memoryview(result).cast("B")
                if len(output) < NONCE_SIZE + len(source) + TAG_SIZE:
                    raise ValueError("Result buffer too small.")
                # The nonce is written to the result before the plaintext is read, and the ciphertext
                # lands at an offset: sharing memory would destroy the plaintext and fail to authenticate.
                if ArrayUtility.overlaps(plaintext, result):
                    raise ValueError("The plaintext and result buffers must not overlap: encrypt cannot run in place.")

                if self.budget.consume():
                    span.add_event(EventNames.ENCRYPTION_BUDGET_WARNING,
                                   {AttributeNames.ENCRYPTION_COUNT: self.budget.count, AttributeNames.ENCRYPTION_LIMIT: self.budget.limit})
                    # A span event alone is lost without a tracer; the log is not.
                    HkdfGuardLog.encryption_budget_warning(self._logger, self.budget.count, self.budget.limit)

                total = NONCE_SIZE + len(source) + TAG_SIZE
                nonce = os.urandom(NONCE_SIZE)
                output[:NONCE_SIZE] = nonce
                aes.encrypt_into(nonce, source, memoryview(aad), output[NONCE_SIZE:total])
                return total
        finally:
            self._exit()
            ArrayUtility.zero_memory(plaintext)

    def decrypt(self, ciphertext: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        written = self.try_decrypt(ciphertext, result, aad=aad)
        if written is None:
            raise ObjectClosedError(f"This {self.algorithm.name} session has been closed.")
        return written

    def try_decrypt(self, ciphertext: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int | None:
        """Decrypts, unless this session is closed - then returns ``None``, having done nothing."""
        aes = self._enter()
        if aes is None:
            return None
        try:
            return self._decrypt_with(aes, ciphertext, result, aad)
        finally:
            self._exit()

    def _decrypt_with(self, aes: AESGCM | ChaCha20Poly1305, ciphertext: Buffer, result: WritableBuffer, aad: Buffer) -> int:
        telemetry = HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED
        source = memoryview(ciphertext).cast("B")
        with telemetry.start_span(SpanNames.CryptoProviderManaged.DECRYPT) as span:
            span.set_attribute(AttributeNames.ALGORITHM, _ALGORITHM_NAMES[self.algorithm])
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.CryptoProviderManaged.DECRYPT,
                                                  {AttributeNames.CIPHERTEXT_LENGTH: len(source), AttributeNames.AAD_LENGTH: len(memoryview(aad))})

            if len(source) < NONCE_SIZE + TAG_SIZE:
                raise ValueError("Ciphertext too short.")

            length = len(source) - NONCE_SIZE - TAG_SIZE
            output = memoryview(result).cast("B")
            if len(output) < length:
                raise ValueError("Result buffer too small.")

            try:
                aes.decrypt_into(source[:NONCE_SIZE], source[NONCE_SIZE:], memoryview(aad), output[:length])
            except BaseException as error:
                # Whatever stopped it, plaintext may already be in result: written before the tag
                # was checked (InvalidTag), or part way through.
                ArrayUtility.zero_memory(output[:length])
                if isinstance(error, InvalidTag):
                    raise AuthenticationTagMismatchError() from None
                raise
            return length

    def close(self) -> None:
        """Releases the cipher, and with it ``cryptography``'s own copy of the key, and zeroes this
        session's key buffer - at once, or as the last operation already using it finishes, which this
        doesn't wait for. Safe to call more than once."""
        with self._lock:
            if self._aes is None:
                return
            self._aes = None
        self._exit()


class AesGcmCryptoSession(AeadCryptoSession):
    """AES-256-GCM keyed by the DEK itself (aead-sessions-v1 §3.2). See :class:`AeadCryptoSession`."""

    algorithm: ClassVar[AeadAlgorithm] = AeadAlgorithm.AES_256_GCM

    def __init__(self, key: bytearray, budget: EncryptionBudget | None = None, logger: logging.Logger | None = None) -> None:
        """:param key: the 32-byte DEK; owned by this session from here on, and zeroed on close
        :raises ValueError: the key is empty, all zero, or not exactly 32 bytes"""
        super().__init__(key, budget, logger, AESGCM)


class ChaCha20Poly1305CryptoSession(AeadCryptoSession):
    """ChaCha20-Poly1305 keyed by ``K_chacha``, a subkey derived from the DEK
    (:func:`derive_chacha20_poly1305_key`). The session holds ``K_chacha`` only, zeroed on close; the
    DEK it came from is never kept. See :class:`AeadCryptoSession`."""

    algorithm: ClassVar[AeadAlgorithm] = AeadAlgorithm.CHACHA20_POLY1305

    def __init__(self, chacha_key: bytearray, budget: EncryptionBudget | None = None, logger: logging.Logger | None = None) -> None:
        """:param chacha_key: ``K_chacha``, already derived; owned by this session from here on, and
            zeroed on close. Use :meth:`from_dek` to start from a DEK.
        :raises ValueError: the key is empty, all zero, or not exactly 32 bytes"""
        super().__init__(chacha_key, budget, logger, ChaCha20Poly1305)

    @classmethod
    def from_dek(cls, dek: bytearray, budget: EncryptionBudget | None = None, logger: logging.Logger | None = None) -> ChaCha20Poly1305CryptoSession:
        """A session over the ``K_chacha`` derived from ``dek``. Takes ownership of ``dek`` and zeroes
        it before returning or raising: the session needs only ``K_chacha``.

        :raises ValueError: ``dek`` is empty, all zero, or not exactly 32 bytes
        """
        chacha_key = bytearray(KEY_LENGTH)
        try:
            if ArrayUtility.is_null_or_empty(dek):
                raise ValueError("The key must not be empty or all zero.")
            if len(dek) != KEY_LENGTH:
                raise ValueError(f"The key must be exactly {KEY_LENGTH} bytes.")
            derive_chacha20_poly1305_key(dek, chacha_key)
            return cls(chacha_key, budget, logger)
        except BaseException:
            ArrayUtility.zero_memory(chacha_key)
            raise
        finally:
            ArrayUtility.zero_memory(dek)
