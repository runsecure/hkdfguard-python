"""The interfaces every HkdfGuard component is written against."""

from __future__ import annotations

import asyncio
import os
from abc import ABC, abstractmethod
from collections.abc import Buffer, Callable, Mapping
from dataclasses import dataclass
from types import TracebackType
from typing import NamedTuple, Self

from hkdfguard.abstractions._algorithms import AeadAlgorithm
from hkdfguard.abstractions._buffers import WritableBuffer
from hkdfguard.abstractions._streams import AsyncBinaryDestination, BinaryDestination


class _Closable(ABC):
    """Something that owns resources: close it, or use it in a ``with`` block."""

    @abstractmethod
    def close(self) -> None:
        """Releases what this object holds. Safe to call more than once."""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class KeyTrackingValue:
    """A value together with the key ring version it was encrypted under - what an
    :class:`EncryptedFormatProvider` formats into, and parses back out of, the stored string.
    :attr:`value` is the value form (:class:`~hkdfguard.abstractions.AeadValue`):
    ``base64(nonce || ciphertext || tag)`` as ASCII bytes, the text after ``enc::v<n>::``."""

    key_version: int
    value: bytes


class VersionedKey(NamedTuple):
    """A key ring version together with its key - what :meth:`KeyRing.get_current` returns."""

    version: int
    key: DataEncryptionKey


class CryptoProvider(_Closable):
    """Holds one data encryption key, used with one :class:`AeadAlgorithm` for its whole life, and
    performs the AEAD with it. Every member speaks the value form
    (:class:`~hkdfguard.abstractions.AeadValue`): ``base64(nonce(12) || ciphertext || tag(16))`` as
    ASCII bytes, exactly the text after ``enc::v<n>::``. None takes raw ciphertext.

    **Implementations must zero** ``plaintext`` **in every encrypt**, before returning and on every
    failure path - including when the key is unavailable (suspended or closed) and the call fails
    before any encryption happens. :class:`DataEncryptionKey` promises its callers exactly this.
    Decrypt never modifies its value.
    """

    @property
    @abstractmethod
    def algorithm(self) -> AeadAlgorithm:
        """The one algorithm this provider's key is used with; fixed when it is created."""

    @abstractmethod
    def encrypt(self, plaintext: WritableBuffer, aad: Buffer, value: WritableBuffer) -> int:
        """Encrypts ``plaintext``, bound to ``aad``, and writes its value.

        :param plaintext: the bytes to protect; zeroed before this returns or raises
        :param aad: additional authenticated data, which decrypt must be given again; empty for none
        :param value: receives the value: at least :meth:`get_value_buffer_length` bytes
        :returns: the value's length, ``AeadValue.get_length`` of the plaintext's length
        """

    @abstractmethod
    def decrypt(self, value: Buffer, aad: Buffer, result: WritableBuffer) -> int:
        """Authenticates and decrypts a value bound to ``aad``.

        :param value: the value; never modified
        :param aad: the additional authenticated data it was encrypted with
        :param result: receives the plaintext: at least :meth:`get_max_plaintext_length` bytes
        :returns: the plaintext's length
        """

    @abstractmethod
    def get_value_buffer_length(self, plaintext_length: int) -> int:
        """The buffer encrypt needs for ``plaintext_length`` bytes of plaintext: the value's length,
        plus any working room the provider needs."""

    @abstractmethod
    def get_max_plaintext_length(self, value_length: int) -> int:
        """An upper bound on the plaintext in a value of ``value_length`` bytes."""


class CryptoProviderFactory(ABC):
    """Mints the :class:`CryptoProvider` instances a key ring holds, one per key version.
    ``hkdfguard-dataencryptionkey`` holds no reference to native code: key files and native ephemeral
    keys reach the native library only through a factory that has one."""

    @abstractmethod
    def open_key_file(self, service_name: str, key_file_path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """A provider over the DEK in a key file, which only the native library reads.

        :param service_name: the service whose KEK the key file is wrapped under
        :param key_file_path: the key file's full path, as :func:`os.path.abspath` gives it
        :param algorithm: the one algorithm the key file's DEK is used with
        :raises PlatformNotSupportedError: this factory opens no key files
        """

    @abstractmethod
    def create_native_ephemeral(self, service_name: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        """A provider over a fresh DEK the native library generates, wraps under the service's KEK and
        keeps; the ring holds only the wrapped payload, in memory.

        :raises PlatformNotSupportedError: this factory has no native library, or the library can't
            hold wrapped keys
        """

    @abstractmethod
    def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
        """A provider over a fresh random DEK held in this process's memory, with no KEK: protected
        only by the process's memory, and gone with the provider.

        :raises PlatformNotSupportedError: this platform has no managed implementation of the algorithm
        """


class DataEncryptionKey(ABC):
    """One data encryption key (DEK), used with one :class:`AeadAlgorithm`: AEAD-encrypts and
    decrypts byte payloads under it. Every encrypted payload is a value
    (:class:`~hkdfguard.abstractions.AeadValue`): ``base64(nonce || ciphertext || tag)`` as ASCII
    bytes, the text after ``enc::v<n>::``.

    **Encrypt consumes its plaintext.** The ``plaintext`` buffer is zeroed before encrypt returns,
    and also when it raises, so a secret handed in is never left behind in the caller's buffer.
    Decrypt never modifies its value.
    """

    @property
    @abstractmethod
    def algorithm(self) -> AeadAlgorithm:
        """The one algorithm this key is used with."""

    @abstractmethod
    def encrypt(self, plaintext: WritableBuffer, *, aad: Buffer = b"") -> bytes:
        """Encrypts ``plaintext`` (zeroed before this returns or raises), bound to ``aad``.

        :returns: the value, sized exactly, ready to be stored
        """

    @abstractmethod
    def encrypt_into(self, plaintext: WritableBuffer, value: WritableBuffer, *, aad: Buffer = b"") -> int:
        """:meth:`encrypt` into a caller's buffer.

        :param value: receives the value: at least :meth:`get_value_buffer_length` bytes
        :returns: the value's length
        """

    @abstractmethod
    def get_value_buffer_length(self, plaintext_length: int) -> int:
        """The buffer :meth:`encrypt_into` needs for ``plaintext_length`` bytes."""

    @abstractmethod
    def decrypt(self, value: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        """Decrypts and authenticates ``value``, encrypted with the same ``aad``, into ``result``
        (at least ``AeadValue.get_max_plaintext_length(len(value))`` bytes), which the caller owns
        and should zero once done.

        :returns: the number of bytes written to ``result``
        """


class KeyRing(ABC):
    """Data encryption keys tracked by version, one of which is current. Anything that encrypts asks
    for the current key on every operation, so it follows rotation; anything that decrypts asks for
    the exact version the value was encrypted under, so older values still decrypt."""

    @property
    @abstractmethod
    def current_version(self) -> int:
        """The version new values are encrypted under - the highest registered.

        :raises RuntimeError: no key has been registered yet
        """

    @abstractmethod
    def get_current(self) -> VersionedKey:
        """The current version together with its key, read atomically.

        :raises RuntimeError: no key has been registered yet
        """

    @abstractmethod
    def get(self, version: int) -> DataEncryptionKey:
        """The key registered for ``version``.

        :raises KeyNotFoundError: no key is registered for this version
        """

    @abstractmethod
    def find(self, version: int) -> DataEncryptionKey | None:
        """The key registered for ``version``, or ``None``."""

    def add_rotation_callback(self, on_rotated: Callable[[int], None]) -> None:  # noqa: B027 - a no-op default, not an abstract member
        """Has the ring call ``on_rotated``, with the new current version, each time a version it
        adds becomes current (a scheduled or early rotation, or an add above the current version),
        before any version that one superseded can be retired. A cache uses it to re-encrypt what it
        holds under the new key while the old key still decrypts. The ring holds the callback weakly
        (:class:`weakref.ref`), so it never keeps its owner alive: keep a reference to the callable
        for as long as it should run - a bound method made on the spot would be collected at once.
        It runs on the thread that added the version, and an exception from it is ignored. The
        default does nothing, for a ring that never retires a key."""


class EncryptedFormatProvider(ABC):
    """Writes a key version and its value (:class:`~hkdfguard.abstractions.AeadValue`) into the
    stored string, and reads them back. The value is already text, so a format provider only copies it."""

    @abstractmethod
    def format(self, key_version: int, value: Buffer) -> str:
        """The stored string for ``value`` (ASCII bytes; providers produce only canonical values),
        encrypted under ``key_version``."""

    @abstractmethod
    def parse(self, encrypted: str) -> KeyTrackingValue:
        """The key version and value in a stored string; the value as ASCII bytes, not decoded.

        :raises EncryptedFormatError: ``encrypted`` isn't in this format, or its value isn't canonical
        """

    @abstractmethod
    def get_max_decrypted_length(self, encrypted: str) -> int:
        """An upper bound on the decrypted plaintext's UTF-8 length, from the value's length alone
        (``AeadValue.get_max_plaintext_length``), without decoding it - always safe to size a result
        buffer to.

        :raises EncryptedFormatError: ``encrypted`` is malformed
        """


class DataProtector(ABC):
    """A named, string-level protector: its name is the Additional Authenticated Data for every
    encrypt/decrypt, binding a protected value to the purpose it was protected for. Keys come from a
    :class:`KeyRing` on every call."""

    @abstractmethod
    def encrypt(self, plaintext: str) -> str:
        """Encrypts ``plaintext`` and formats the result. The ``bytearray`` this call encodes it into is
        zeroed, but ``plaintext`` itself and the temporary ``bytes`` CPython makes while encoding it are
        immutable and are not. Callers who need the secret erased should hold it in a buffer instead."""

    @abstractmethod
    def decrypt(self, encrypted: str, result: WritableBuffer) -> int:
        """Parses and decrypts ``encrypted``, writing the plaintext's UTF-8 bytes to ``result`` -
        never materializing it as a ``str``.

        :returns: the number of bytes written
        """

    @abstractmethod
    def get_max_decrypted_length(self, encrypted: str) -> int:
        """An upper bound on the number of bytes :meth:`decrypt` will write."""


class PipelineValueEncryptor(ABC):
    """What a :class:`SecretPipelineWriter` encrypts secrets with: a :class:`PipelineDataProtector`,
    whose DEK is in this process, or ``hkdfguard-cryptoprovider-pipelineagent``'s ``PipelineAgent``,
    whose DEK never is. Each value is bound to the secret it is encrypted for by
    :class:`ProtectedConfigurationPurpose`, and stamped with the key version its key will be registered
    under."""

    @abstractmethod
    def encrypt(self, plaintext: str | Buffer, secret_identifier: str) -> str:
        """Encrypts ``plaintext`` bound to ``secret_identifier`` and formats the result.

        :param plaintext: the secret to protect: a ``str``, or its UTF-8 bytes in a buffer
            (``bytes``, ``bytearray``, ``memoryview``) - checked to be well-formed UTF-8 where it
            lies, never decoded into a ``str``, so a secret that must not become one can be
            encrypted. Read, never written: the caller owns it, and should zero a writable buffer
            once done (the copy encrypted from inside this call is zeroed). A ``str`` can't be
            zeroed, nor can the temporary ``bytes`` CPython makes while encoding it.
        :param secret_identifier: the configuration key the value will be stored under (full
            path, e.g. ``"ConnectionStrings:Admin"``); whoever decrypts it must name the same secret
        :returns: the formatted, encrypted value
        :raises TypeError: ``plaintext`` is neither a ``str`` nor a buffer
        :raises ValueError: ``secret_identifier`` is empty or not valid UTF-16, a ``str``
            ``plaintext`` holds an unpaired surrogate, or a buffer isn't well-formed UTF-8
        """


class PipelineDataProtector(PipelineValueEncryptor, _Closable):
    """A short-lived protector for a pipeline that must encrypt secrets before a durable KEK exists.
    Every encrypt/decrypt names the secret it protects - its full configuration key, e.g.
    ``"ConnectionStrings:Admin"`` - which is bound in as AAD via :class:`ProtectedConfigurationPurpose`,
    so once this key is wrapped and registered at :attr:`key_version`, reading that configuration key
    reveals the value, and a value copied under any other key fails authentication. It owns a single
    in-memory key for its whole lifetime and exposes it at the end so it can be wrapped."""

    @property
    @abstractmethod
    def key_version(self) -> int:
        """The version stamped on every value - the version this key will be registered under."""

    @abstractmethod
    def decrypt(self, encrypted: str, secret_identifier: str, result: WritableBuffer) -> int:
        """Decrypts into ``result`` as UTF-8, verifying ``encrypted`` was protected for ``secret_identifier``.

        :returns: the number of bytes written
        """

    @abstractmethod
    def get_max_decrypted_length(self, encrypted: str) -> int:
        """An upper bound on the number of bytes :meth:`decrypt` will write."""

    @abstractmethod
    def get_key_as_base64(self) -> memoryview:
        """The DEK, base64-encoded as ASCII, for handing to the ``hkdfguard`` tool - ``wrap`` on the
        host, or ``seal-dek`` in the pipeline - on standard input (``--dek-stdin``): a read-only view
        of a buffer the protector zeroes on close. Never pass it as a command-line argument or
        environment variable, and never write it to a secret store, a pipeline variable, an artifact,
        a cache or a log."""

    @abstractmethod
    def write_dek(self, destination: BinaryDestination) -> None:
        """Writes the DEK to ``destination`` exactly as ``hkdfguard wrap --dek-stdin`` and
        ``hkdfguard seal-dek --dek-stdin`` read it - its base64 form as ASCII, with no line ending -
        and flushes it. For the tool's standard input, local or remote: the stdin of
        ``hkdfguard seal-dek ... --dek-stdin`` in the pipeline, or of
        ``ssh -T host sudo -n hkdfguard wrap ... --dek-stdin``, from :class:`subprocess.Popen`. The
        bytes are written from a ``bytearray`` zeroed once the write and flush complete, or fail; no
        ``str`` is ever made of them. ``destination`` is left open: close it afterwards, so the tool
        sees the end of its input. Blocks until the write and flush return.

        :param destination: where to write the DEK: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises ObjectClosedError: the protector has been closed; nothing is written
        """

    @abstractmethod
    async def write_dek_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_dek` to an asyncio stream - the stdin of
        :func:`asyncio.create_subprocess_exec` - drained rather than flushed, without blocking the
        event loop (.NET's ``WriteDekAsync``). Cancelling the awaiting task stops the drain; the
        buffer is zeroed all the same.

        :param destination: where to write the key: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises ObjectClosedError: the protector has been closed; nothing is written
        """


class SecretPipelineWriter(_Closable):
    """The end of a provisioning pipeline that delivers secrets from a secret store as one encrypted
    file per secret - the folder layout ``FilePerSecretCache`` reads at runtime - before a durable KEK
    exists. An implementation is given the secrets to pull and a :class:`PipelineValueEncryptor` - a
    :class:`PipelineDataProtector`, say - when it is created; :meth:`pull_secrets` reads each secret
    and encrypts it at once, bound to its file name, keeping only the encrypted value; :meth:`write_protected_secret_files` then writes one
    file per secret, or :meth:`write_json_secrets` one JSON file of them all - each also to a
    process's standard input, as a tar archive of the files or as the JSON. No key ring is involved:
    the protector's DEK is the only key, and it is delivered to the host - ``hkdfguard wrap``, or
    ``hkdfguard seal-dek`` for signed delivery - once the files are written.

    The protector belongs to the caller and is never closed by the writer. Closing the writer (or
    leaving its ``with`` block) releases its connection to the secret store.
    """

    @property
    @abstractmethod
    def protected_secrets(self) -> Mapping[str, str]:
        """Every secret pulled, by file name: its value encrypted by the protector and formatted, as
        its file will hold it. Empty until :meth:`pull_secrets` (or :meth:`pull_secrets_async`)
        completes. A read-only view, which a later pull changes."""

    @abstractmethod
    def pull_secrets(self) -> None:
        """Reads every secret the writer was created with and encrypts each value, keeping it in
        :attr:`protected_secrets` - replacing whatever an earlier pull kept. Blocks the calling
        thread until the store has answered every read.

        :raises KeyNotFoundError: a secret has no value; every other secret is kept
        """

    async def pull_secrets_async(self) -> None:
        """:meth:`pull_secrets` without blocking the event loop. The default runs pull_secrets in a
        worker thread (:func:`asyncio.to_thread`); a writer with an asyncio-capable client overrides
        it. Cancel it by cancelling the task awaiting it: nothing is kept then.

        :raises KeyNotFoundError: a secret has no value; every other secret is kept
        """
        await asyncio.to_thread(self.pull_secrets)

    @abstractmethod
    def write_protected_secret_files(self, folder_path: str | os.PathLike[str], *, replace_existing: bool = True) -> None:
        """Writes every secret in :attr:`protected_secrets` as a file in ``folder_path``, creating the
        folder if it doesn't exist: the file named for it, holding its encrypted, formatted value as
        UTF-8. A file already there by that name is replaced, unless ``replace_existing`` is false:
        then nothing is written if any of the files is already there, in any case.

        :param folder_path: the folder to write to, absolute or relative to the working directory
        :param replace_existing: whether a file already there by a secret's name is replaced (the
            default) or refused
        :raises TypeError: ``folder_path`` is ``None``
        :raises ValueError: ``folder_path`` is empty
        :raises RuntimeError: no pull has completed
        :raises FileExistsError: ``replace_existing`` is false and a file is already there
        """

    @abstractmethod
    def write_json_secrets(self, file_path: str | os.PathLike[str]) -> None:
        """Writes every secret in :attr:`protected_secrets` to one JSON file at ``file_path``,
        creating its folder if it doesn't exist: a single object with a member per secret, its file
        name mapped to its encrypted, formatted value. A file already there is replaced.

        :param file_path: the file to write, absolute or relative to the working directory
        :raises TypeError: ``file_path`` is ``None``
        :raises ValueError: ``file_path`` is empty
        :raises RuntimeError: no pull has completed
        """

    @abstractmethod
    def write_protected_secret_files_to_stream(self, destination: BinaryDestination) -> None:
        """Writes every secret in :attr:`protected_secrets` to ``destination`` as a tar archive of
        the files :meth:`write_protected_secret_files` would write - for a remote tar to unpack, e.g.
        the stdin of ``ssh -T host sudo -n tar -x --no-same-owner -f - -C folder``. ``destination`` is
        flushed and left open: close it afterwards, so tar sees the end of its input.

        :param destination: where to write the archive: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed
        """

    @abstractmethod
    async def write_protected_secret_files_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_protected_secret_files_to_stream` to an asyncio stream, drained rather than
        flushed, without blocking the event loop (.NET's ``WriteProtectedSecretFilesAsync``).
        Cancelling the awaiting task stops the drain.

        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed
        """

    @abstractmethod
    def write_json_secrets_to_stream(self, destination: BinaryDestination) -> None:
        """Writes every secret in :attr:`protected_secrets` to ``destination`` as the JSON object
        :meth:`write_json_secrets` would write - for a remote command to store, e.g. the stdin of
        ``ssh -T host sudo -n tee /etc/app/secrets.json``. ``destination`` is flushed and left open:
        close it afterwards, so the remote command sees the end of its input.

        :param destination: where to write the JSON: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed
        """

    @abstractmethod
    async def write_json_secrets_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_json_secrets_to_stream` to an asyncio stream, drained rather than flushed,
        without blocking the event loop (.NET's ``WriteJsonSecretsAsync``). Cancelling the awaiting
        task stops the drain.

        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed
        """


class ProtectedReadOnlyCache(ABC):
    """Read surface of a concurrent name -> encrypted-value cache. Names match ignoring ASCII case
    only ("Item" and "ITEM" are one name; "café" and "CAFÉ" are two), and each value is bound to its
    name, so it can only be revealed under the name it was stored for. A missing name reads as 0
    bytes rather than raising.

    A cache that may have to fetch a value over the network on a miss (a remote secret store) does
    that I/O without blocking the event loop in :meth:`decrypt_async` and
    :meth:`find_max_decrypted_length_async`, where the synchronous members block the calling thread
    until it completes. Their default implementations call the synchronous members, which is all an
    in-memory cache needs. Failures raise from the ``await``; cancelling the awaiting task stops it
    waiting for a fetch. Zero ``result`` once the value is used, as with any buffer holding plaintext.
    """

    @abstractmethod
    def decrypt(self, name: str, result: WritableBuffer) -> int:
        """Decrypts the value stored under ``name`` into ``result``.

        :returns: the number of bytes written, or 0 if nothing is stored under ``name``
        """

    @abstractmethod
    def find_max_decrypted_length(self, name: str) -> int | None:
        """An upper bound on the bytes :meth:`decrypt` will write for ``name``; ``None`` if nothing
        is stored under it."""

    async def decrypt_async(self, name: str, result: WritableBuffer) -> int:
        """Decrypts the value stored under ``name`` into ``result``, as :meth:`decrypt` does,
        fetching it without blocking the event loop first if the cache must. The default calls
        :meth:`decrypt`.

        :returns: the number of bytes written, or 0 if nothing is stored under ``name``
        """
        return self.decrypt(name, result)

    async def find_max_decrypted_length_async(self, name: str) -> int | None:
        """:meth:`find_max_decrypted_length`, fetching the value without blocking the event loop
        first if the cache must. The default calls :meth:`find_max_decrypted_length`.

        :returns: the upper bound, or ``None`` if nothing is stored under ``name``
        """
        return self.find_max_decrypted_length(name)


class ProtectedCache(ProtectedReadOnlyCache):
    """Read/write surface of a concurrent name -> encrypted-value cache. Nothing here holds
    plaintext beyond a single call - only the encrypted bytes are retained."""

    @abstractmethod
    def add(self, name: str, plaintext: WritableBuffer | str) -> None:
        """Encrypts ``plaintext`` and stores it under ``name``. A buffer is zeroed as a side effect;
        a ``str`` can't be, and neither can the temporary ``bytes`` made while encoding it; the
        ``bytearray`` it is encoded into is.

        :raises ValueError: a value is already stored under this name
        """

    @abstractmethod
    def add_or_update(self, name: str, plaintext: WritableBuffer | str) -> None:
        """Encrypts ``plaintext`` and stores it under ``name``, replacing any value stored there."""
