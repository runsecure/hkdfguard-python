"""A key held by the native HkdfGuard library."""

from __future__ import annotations

import contextlib
import logging
import threading
from collections.abc import Buffer, Callable
from typing import Final

from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    ArrayUtility,
    CryptographicError,
    CryptoProvider,
    ObjectClosedError,
    WritableBuffer,
)
from hkdfguard.diagnostics import HkdfGuardLog
from hkdfguard.native._aead import NativeAead
from hkdfguard.native._errors import NativeKeyIdentity, Phase, map_status
from hkdfguard.native.interop import HkdfGuardNative, NativeStatus

OPEN_AAD: Final = b"HkdfGuard.Native:open"
"""The open probe's AAD: matches no purpose a protector or cache produces."""

_RELEASE_OPERATION: Final = "hkdfguard.native.release_wrapped_key"


class NativeCryptoProvider(CryptoProvider):
    """A key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral key's (a
    payload the library generated and wrapped, kept here in memory only). The DEK - and, for
    ChaCha20-Poly1305, ``K_chacha`` - never enters Python's memory: every call hands the caller's
    buffers straight to the library, which encrypts into the value form
    (:class:`~hkdfguard.abstractions.AeadValue`) and decrypts from it. Nothing is copied or
    base64-encoded here.

    Created only by :class:`NativeCryptoProviderFactory`, which opens the key's native session first.
    Thread-safe. A call that has to reopen the session (after an idle eviction, or a key file change)
    does so on the calling thread, which on a TPM takes tens to hundreds of milliseconds; every other
    call is in-memory AEAD.
    """

    def __init__(self, native: NativeAead, service_name: str, key_file_path: str | None, payload: bytearray | None,  # noqa: PLR0917 - private: the factory's
                 algorithm: AeadAlgorithm, logger: logging.Logger | None) -> None:
        """Use :class:`NativeCryptoProviderFactory`.

        :param payload: a native ephemeral key's payload, exactly its length; owned by this provider
            from here on. ``None`` for a key file.
        """
        self._native = native
        self._service_name = service_name
        self._key_file_path = key_file_path
        # A native ephemeral key's payload: never exposed, logged or written anywhere.
        self._payload = payload
        self._algorithm = algorithm
        self._logger = logger
        self._identity = NativeKeyIdentity(service_name, key_file_path, algorithm)

        # 1 while the provider is open, plus one per call in flight. close takes the 1 away; whoever
        # brings it to 0 releases a native ephemeral key's session and zeroes its payload - so
        # neither happens under a call still using them, and close never waits for a call.
        self._lock = threading.Lock()
        self._references = 1
        self._closed = False

        # §12: logged once per change, never per call.
        self._suspended = False
        self._logged_encryption_limit = False
        self._logged_rotation_required = False
        self._logged_payload_expired = False

    @classmethod
    def _for_key_file(cls, native: NativeAead, service_name: str, key_file_path: str, algorithm: AeadAlgorithm,
                      logger: logging.Logger | None) -> NativeCryptoProvider:
        return cls(native, service_name, key_file_path, None, algorithm, logger)

    @classmethod
    def _for_wrapped_key(cls, native: NativeAead, service_name: str, payload: bytearray, algorithm: AeadAlgorithm,
                         logger: logging.Logger | None) -> NativeCryptoProvider:
        return cls(native, service_name, None, payload, algorithm, logger)

    @property
    def service_name(self) -> str:
        """The service whose KEK the key is wrapped under."""
        return self._service_name

    @property
    def key_file_path(self) -> str | None:
        """The key file's full path; ``None`` for a native ephemeral key."""
        return self._key_file_path

    @property
    def algorithm(self) -> AeadAlgorithm:
        return self._algorithm

    @property
    def _is_wrapped(self) -> bool:
        """Whether this is a native ephemeral key, whose payload lives only in this provider."""
        return self._payload is not None

    @property
    def _payload_is_zeroed(self) -> bool:
        """Tests only: whether the payload has been zeroed (after the last reference went)."""
        return self._payload is not None and not any(self._payload)

    def get_value_buffer_length(self, plaintext_length: int) -> int:
        """The value form's length plus one byte, for the NUL the library writes after it.

        :raises ValueError: ``plaintext_length`` is negative or over the native maximum
        """
        return HkdfGuardNative.aead_value_length(plaintext_length) + 1

    def get_max_plaintext_length(self, value_length: int) -> int:
        return AeadValue.get_max_plaintext_length(value_length)

    def encrypt(self, plaintext: WritableBuffer, aad: Buffer, value: WritableBuffer) -> int:
        """:raises ObjectClosedError: the provider has been closed; ``plaintext`` is still zeroed
        :raises ValueError: ``plaintext`` is over the native maximum, or ``value`` is smaller than
            :meth:`get_value_buffer_length`
        :raises EncryptionLimitReachedError: the key reached its encryption budget, or the native
            policy's encrypt_max_age_seconds
        :raises CryptographicError: the native library refused (native-integration-v1 §11)
        """
        try:
            if not self._enter():
                raise ObjectClosedError("This native crypto provider has been closed.")
            try:
                length = len(memoryview(plaintext).cast("B"))
                if length > HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH:
                    raise ValueError(f"The plaintext is over the native maximum of {HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH} bytes.")
                expected = HkdfGuardNative.aead_value_length(length)
                if len(memoryview(value).cast("B")) < expected + 1:
                    raise ValueError("Value buffer too small.")

                if self._payload is None:
                    status, written = self._native.encrypt(self._service_name, self._key_file_path or "", self._algorithm, aad, plaintext, value)
                else:
                    status, written = self._native.encrypt_wrapped(self._service_name, self._payload, self._algorithm, aad, plaintext, value)

                if status != NativeStatus.OK:
                    raise self._failed(status, Phase.ENCRYPT)

                self._on_success()
                if written != expected:
                    ArrayUtility.zero_memory(value)
                    raise CryptographicError(
                        f"{self._identity}: the native library reported writing {written} characters, not the {expected} a value of {length} bytes takes.")
                return written
            finally:
                self._exit()
        finally:
            # Every path, including those that never reach the library.
            ArrayUtility.zero_memory(plaintext)

    def decrypt(self, value: Buffer, aad: Buffer, result: WritableBuffer) -> int:
        """:raises ObjectClosedError: the provider has been closed
        :raises ValueError: ``value`` can't be a value (its length isn't a multiple of 4, or is below
            40), or ``result`` is smaller than :meth:`get_max_plaintext_length`
        :raises AuthenticationTagMismatchError: the value was altered, its AAD differs, or it was
            encrypted under another algorithm or DEK
        :raises CryptographicError: the native library refused (native-integration-v1 §11)
        """
        if not self._enter():
            raise ObjectClosedError("This native crypto provider has been closed.")
        try:
            # The format provider has already refused anything that isn't canonical: a backstop.
            value_length = len(memoryview(value).cast("B"))
            if value_length % 4 or value_length < AeadValue.MIN_LENGTH:
                raise ValueError("Value malformed.")
            maximum = self.get_max_plaintext_length(value_length)
            if len(memoryview(result).cast("B")) < maximum:
                raise ValueError("Result buffer too small.")

            if self._payload is None:
                status, written = self._native.decrypt(self._service_name, self._key_file_path or "", self._algorithm, aad, value, result)
            else:
                status, written = self._native.decrypt_wrapped(self._service_name, self._payload, self._algorithm, aad, value, result)

            if status != NativeStatus.OK:
                raise self._failed(status, Phase.DECRYPT)

            self._on_success()
            if not 0 <= written <= maximum:
                ArrayUtility.zero_memory(result)
                raise CryptographicError(
                    f"{self._identity}: the native library reported {written} bytes of plaintext, outside the 0-{maximum} a value of "
                    f"{value_length} characters holds.")
            return written
        finally:
            self._exit()

    def _open(self) -> None:
        """The §6.2 probe: an empty plaintext under :data:`OPEN_AAD`, its value discarded. Runs every
        check a first call runs - key file trust, KEK access, policy, memory locking, the algorithm -
        so a bad key fails here rather than at the first encrypt.

        :raises Exception: the §11 exception for the open phase
        """
        value = bytearray(AeadValue.MIN_LENGTH + 1)
        try:
            if self._payload is None:
                status, _ = self._native.encrypt(self._service_name, self._key_file_path or "", self._algorithm, OPEN_AAD, bytearray(), value)
            else:
                status, _ = self._native.encrypt_wrapped(self._service_name, self._payload, self._algorithm, OPEN_AAD, bytearray(), value)
        finally:
            ArrayUtility.zero_memory(value)
        if status != NativeStatus.OK:
            raise map_status(status, Phase.OPEN, self._identity, self._native)

    def _failed(self, status: NativeStatus, phase: Phase) -> Exception:
        self._log(status)
        return map_status(status, phase, self._identity, self._native)

    def _on_success(self) -> None:
        with self._lock:
            resumed, self._suspended = self._suspended, False
        if resumed:
            _quietly(lambda: HkdfGuardLog.native_key_access_resumed(self._logger, str(self._identity)))

    def _log(self, status: NativeStatus) -> None:
        if self._logger is None:
            return
        key = str(self._identity)
        logger = self._logger
        with self._lock:
            match status:
                case NativeStatus.SESSION_SUSPENDED if not self._suspended:
                    self._suspended = True
                    action: Callable[[], None] | None = lambda: HkdfGuardLog.native_key_access_suspended(logger, key)  # noqa: E731
                case NativeStatus.ENCRYPTION_LIMIT_REACHED if not self._logged_encryption_limit:
                    self._logged_encryption_limit = True
                    action = lambda: HkdfGuardLog.native_encryption_limit_reached(logger, key)  # noqa: E731
                case NativeStatus.KEY_ROTATION_REQUIRED if not self._logged_rotation_required:
                    self._logged_rotation_required = True
                    remedy = "Deploy a new key file at a higher version." if self._payload is None else "The ring rotates to a new ephemeral key."
                    action = lambda: HkdfGuardLog.native_key_rotation_required(logger, key, remedy)  # noqa: E731
                case NativeStatus.PAYLOAD_EXPIRED if not self._logged_payload_expired:
                    self._logged_payload_expired = True
                    action = lambda: HkdfGuardLog.native_payload_expired(logger, key)  # noqa: E731
                case _:
                    action = None
        if action is not None:
            _quietly(action)

    def _enter(self) -> bool:
        # Closed refuses at once: a call still in flight holds a reference, and admitting new calls
        # on it would keep a closed key working for as long as calls overlap.
        with self._lock:
            if self._closed or self._references <= 0:
                return False
            self._references += 1
            return True

    def _exit(self) -> None:
        with self._lock:
            self._references -= 1
            last = self._references == 0
        if last:
            self._release_native_key()

    def _release_native_key(self) -> None:
        """The last reference is gone: a native ephemeral key's session is ended now rather than at
        its idle timeout, and its payload zeroed. A key file's session is the library's to end
        (native-integration-v1 §6.3)."""
        payload = self._payload
        if payload is None:
            return
        try:
            status = self._native.release_wrapped_key(self._service_name, payload)
            if status != NativeStatus.OK:
                error = map_status(status, Phase.OPEN, self._identity, self._native)
                _quietly(lambda: HkdfGuardLog.operation_failed(self._logger, _RELEASE_OPERATION, error))
        except Exception as error:  # idle eviction ends the session anyway, and the payload is about to be gone
            caught = error
            _quietly(lambda: HkdfGuardLog.operation_failed(self._logger, _RELEASE_OPERATION, caught))
        finally:
            ArrayUtility.zero_memory(payload)

    def close(self) -> None:
        """Marks the provider closed; later calls raise :class:`ObjectClosedError`, with the plaintext
        zeroed. Never waits for a call. A key file's native session is left to the library, which
        wipes it after its idle timeout, when the file changes, or at process exit. A native
        ephemeral key's session is released, and its payload zeroed, as soon as calls already in
        flight finish. Safe to call more than once."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._exit()


def _quietly(action: Callable[[], None]) -> None:
    """Runs the application's logger quietly: an exception from it must never replace the exception
    a call is about to raise, nor fail a call that succeeded."""
    with contextlib.suppress(Exception):
        action()
