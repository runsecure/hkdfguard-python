"""A stand-in for the native library, and what hkdfguard-native's unit tests share. Not part of any
distribution: the workspace's pytest and mypy settings put this directory on the import path."""

from __future__ import annotations

import logging
import os
import sys
import threading
import uuid
from collections.abc import Buffer, Callable
from dataclasses import dataclass, field
from enum import Enum

from hkdfguard.abstractions import AeadAlgorithm, AuthenticationTagMismatchError, EncryptionLimitReachedError
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.native import NativeCryptoProvider, NativeCryptoProviderFactory
from hkdfguard.native._aead import NativeAead
from hkdfguard.native._provider import OPEN_AAD
from hkdfguard.native.interop import NativeCapabilities, NativeStatus

SERVICE = "com.hkdfguard.native.test"
ALGORITHMS = [AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305]
ALGORITHMS_AND_STORAGE = [(a, wrapped) for a in ALGORITHMS for wrapped in (False, True)]
STORAGE_IDS = [f"{a.name}-{'wrapped' if wrapped else 'key-file'}" for a, wrapped in ALGORITHMS_AND_STORAGE]


def unique_path() -> str:
    """A fully qualified key file path no other test uses: the factory's algorithm map is process-wide."""
    name = f"{uuid.uuid4().hex}.key"
    return f"C:\\keys\\{name}" if sys.platform == "win32" else f"/keys/{name}"


class CallKind(Enum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    GENERATE_AND_WRAP_DEK = "generate_and_wrap_dek"
    RELEASE_WRAPPED_KEY = "release_wrapped_key"
    OPEN_SECRET_FILE = "open_secret_file"
    UNWRAP_SECRET = "unwrap_secret"


@dataclass
class NativeCall:
    """One call into the fake library, with the very objects it was handed, so tests can prove
    buffers reach it uncopied."""

    kind: CallKind
    service: str
    key_file_path: str | None = None
    payload: bytes | None = None
    algorithm: AeadAlgorithm | None = None
    is_probe: bool = False
    input: object = None
    output: object = None
    payload_object: object = None
    output_length: int = 0
    secret_name: str | None = None


@dataclass
class FakeNativeAead(NativeAead):
    """Real AEAD - each key file (service, path, algorithm) and each generated payload gets its own
    InMemoryCryptoProvider - so values round-trip and a wrong AAD fails authentication. Statuses and
    written counts can be injected per call, and every call is recorded."""

    capabilities_value: NativeCapabilities = NativeCapabilities.AEAD | NativeCapabilities.WRAPPED | NativeCapabilities.SECRETS
    intercept: Callable[[NativeCall], NativeStatus | None] | None = None
    """Returns a status to fail the call with, without doing it (or raises); ``None`` lets it run."""
    override_written: Callable[[NativeCall, int], int] | None = None
    """Replaces the written count of a successful encrypt or decrypt."""
    release_status: NativeStatus = NativeStatus.OK
    describe_raises: bool = False
    payload_length: int = 120
    generated_payloads: list[bytes] = field(default_factory=list)
    secret_files: dict[str, tuple[str, str, bytes]] = field(default_factory=dict)
    """Protected-secret files by path: the service and secret name each was protected under, and the secret."""
    override_secret_lengths: tuple[int, int] | None = None
    """Replaces the wrapped and secret lengths a successful open and unwrap report."""
    _calls: list[NativeCall] = field(default_factory=list)
    _keys: dict[tuple[object, ...], InMemoryCryptoProvider] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def capabilities(self) -> NativeCapabilities:
        return self.capabilities_value

    @property
    def calls(self) -> list[NativeCall]:
        with self._lock:
            return list(self._calls)

    def call_count(self, kind: CallKind) -> int:
        return sum(1 for c in self.calls if c.kind is kind)

    def operations(self) -> list[NativeCall]:
        """The encrypts and decrypts, not counting open probes."""
        return [c for c in self.calls if c.kind in (CallKind.ENCRYPT, CallKind.DECRYPT) and not c.is_probe]

    def describe(self, status: NativeStatus) -> str | None:
        if self.describe_raises:
            raise RuntimeError("describe failed")
        return f"described {status.name}"

    def encrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,
                value: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.ENCRYPT, service, key_file_path, None, algorithm, aad, plaintext, value)
        return self._seal(call, self._file_key(service, key_file_path, algorithm), aad, plaintext, value)

    def decrypt(self, service: str, key_file_path: str, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,
                plaintext: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.DECRYPT, service, key_file_path, None, algorithm, aad, value, plaintext)
        return self._open(call, self._file_key(service, key_file_path, algorithm), aad, value, plaintext)

    def generate_and_wrap_dek(self, service: str, payload: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.GENERATE_AND_WRAP_DEK, service, None, None, None, b"", None, payload)
        if self.intercept is not None and (status := self.intercept(call)) is not None:
            return status, 0
        generated = os.urandom(self.payload_length)
        memoryview(payload).cast("B")[:len(generated)] = generated
        with self._lock:
            self.generated_payloads.append(generated)
        return NativeStatus.OK, len(generated)

    def encrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, plaintext: Buffer,
                        value: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.ENCRYPT, service, None, payload, algorithm, aad, plaintext, value)
        key = self._wrapped_key(service, payload, algorithm)
        if key is None:
            return (self.intercept(call) if self.intercept else None) or NativeStatus.PAYLOAD_AUTH_FAILED, 0
        return self._seal(call, key, aad, plaintext, value)

    def decrypt_wrapped(self, service: str, payload: Buffer, algorithm: AeadAlgorithm, aad: Buffer, value: Buffer,
                        plaintext: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.DECRYPT, service, None, payload, algorithm, aad, value, plaintext)
        key = self._wrapped_key(service, payload, algorithm)
        if key is None:
            return (self.intercept(call) if self.intercept else None) or NativeStatus.PAYLOAD_AUTH_FAILED, 0
        return self._open(call, key, aad, value, plaintext)

    def release_wrapped_key(self, service: str, payload: Buffer) -> NativeStatus:
        self._record(CallKind.RELEASE_WRAPPED_KEY, service, None, payload, None, b"", None, None)
        return self.release_status

    def protect(self, path: str, service: str, secret_name: str, secret: bytes) -> None:
        """What hkdfguard protect does: (re)writes the protected-secret file at ``path``."""
        with self._lock:
            self.secret_files[path] = (service, secret_name, secret)

    def open_secret_file(self, path: str, wrapped: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.OPEN_SECRET_FILE, "", path, None, None, b"", None, wrapped)
        if self.intercept is not None and (status := self.intercept(call)) is not None:
            return status, 0
        with self._lock:
            entry = self.secret_files.get(path)
        if entry is None:
            return NativeStatus.FILE_NOT_FOUND, 0
        # The "wrapped" payload is the path, padded: unwrap_secret looks the file up again by it.
        encoded = path.encode().ljust(48, b"\0")
        memoryview(wrapped).cast("B")[:len(encoded)] = encoded
        return NativeStatus.OK, self.override_secret_lengths[0] if self.override_secret_lengths else len(encoded)

    def unwrap_secret(self, service: str, secret_name: str, wrapped: Buffer, secret: Buffer) -> tuple[NativeStatus, int]:
        call = self._record(CallKind.UNWRAP_SECRET, service, None, wrapped, None, b"", None, secret)
        call.secret_name = secret_name
        if self.intercept is not None and (status := self.intercept(call)) is not None:
            return status, 0
        path = bytes(memoryview(wrapped).cast("B")).rstrip(b"\0").decode()
        with self._lock:
            entry = self.secret_files.get(path)
        if entry is None or entry[0] != service or entry[1] != secret_name:
            return NativeStatus.PAYLOAD_AUTH_FAILED, 0
        memoryview(secret).cast("B")[:len(entry[2])] = entry[2]
        return NativeStatus.OK, self.override_secret_lengths[1] if self.override_secret_lengths else len(entry[2])

    def _seal(self, call: NativeCall, key: InMemoryCryptoProvider, aad: Buffer, plaintext: Buffer, value: Buffer) -> tuple[NativeStatus, int]:
        if self.intercept is not None and (status := self.intercept(call)) is not None:
            return status, 0
        # A copy: InMemoryCryptoProvider zeroes its plaintext, which would hide whether the provider
        # under test does.
        copy = bytearray(memoryview(plaintext).cast("B"))
        out = memoryview(value).cast("B")
        try:
            written = key.encrypt(copy, aad, out)
        except EncryptionLimitReachedError:
            return NativeStatus.ENCRYPTION_LIMIT_REACHED, 0
        out[written] = 0  # the library's NUL
        if self.override_written is not None:
            written = self.override_written(call, written)
        return NativeStatus.OK, written

    def _open(self, call: NativeCall, key: InMemoryCryptoProvider, aad: Buffer, value: Buffer, plaintext: Buffer) -> tuple[NativeStatus, int]:
        if self.intercept is not None and (status := self.intercept(call)) is not None:
            return status, 0
        try:
            written = key.decrypt(value, aad, memoryview(plaintext).cast("B"))
        except AuthenticationTagMismatchError:
            return NativeStatus.CIPHERTEXT_AUTH_FAILED, 0
        except ValueError:
            return NativeStatus.CIPHERTEXT_MALFORMED, 0
        if self.override_written is not None:
            written = self.override_written(call, written)
        return NativeStatus.OK, written

    def _file_key(self, service: str, path: str, algorithm: AeadAlgorithm) -> InMemoryCryptoProvider:
        with self._lock:
            return self._keys.setdefault(("file", service, path, algorithm), InMemoryCryptoProvider.create(algorithm))

    def _wrapped_key(self, service: str, payload: Buffer, algorithm: AeadAlgorithm) -> InMemoryCryptoProvider | None:
        """Only payloads this fake generated are known; a zeroed or altered one fails authentication."""
        data = bytes(memoryview(payload).cast("B"))
        with self._lock:
            if data not in self.generated_payloads:
                return None
            return self._keys.setdefault(("wrapped", service, data, algorithm), InMemoryCryptoProvider.create(algorithm))

    def _record(self, kind: CallKind, service: str, path: str | None, payload: Buffer | None, algorithm: AeadAlgorithm | None,
                aad: Buffer, input_: object, output: object) -> NativeCall:
        input_length = 0 if input_ is None else len(memoryview(input_).cast("B"))  # type: ignore[arg-type]
        call = NativeCall(
            kind, service, path,
            None if payload is None else bytes(memoryview(payload).cast("B")),
            algorithm,
            is_probe=kind is CallKind.ENCRYPT and bytes(memoryview(aad).cast("B")) == OPEN_AAD and input_length == 0,
            input=input_, output=output, payload_object=payload,
            output_length=0 if output is None else len(memoryview(output).cast("B")))  # type: ignore[arg-type]
        with self._lock:
            self._calls.append(call)
        return call


def open_provider(native: NativeAead, algorithm: AeadAlgorithm, wrapped: bool, logger: logging.Logger | None = None) -> NativeCryptoProvider:
    """A key file's provider, or a native ephemeral key's, over ``native``, through the factory."""
    factory = NativeCryptoProviderFactory._with_native(native, logger)
    provider = factory.create_native_ephemeral(SERVICE, algorithm) if wrapped else factory.open_key_file(SERVICE, unique_path(), algorithm)
    assert isinstance(provider, NativeCryptoProvider)
    return provider


class RecordingHandler(logging.Handler):
    """Records every entry. Thread-safe."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def recording_logger() -> tuple[logging.Logger, RecordingHandler]:
    logger = logging.getLogger(f"hkdfguard.native.test.{uuid.uuid4().hex}")
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    handler = RecordingHandler()
    logger.addHandler(handler)
    return logger, handler


class RaisingLogger(logging.Logger):
    """A logger whose every entry raises."""

    def __init__(self) -> None:
        super().__init__("hkdfguard.native.test.raising")

    def log(self, level: int, msg: object, *args: object, **kwargs: object) -> None:
        raise RuntimeError("logger failed")
