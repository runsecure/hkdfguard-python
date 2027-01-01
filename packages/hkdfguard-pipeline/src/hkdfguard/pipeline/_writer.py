"""The shared plumbing of a secret store's SecretPipelineWriter."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import secrets
import stat
import sys
import tarfile
import time
from abc import abstractmethod
from collections.abc import Buffer, Callable, Iterator, Mapping, MutableMapping, Sequence
from dataclasses import dataclass
from typing import ClassVar, Final

from hkdfguard import abstractions
from hkdfguard.abstractions import (
    ArrayUtility,
    AsyncBinaryDestination,
    BinaryDestination,
    KeyNotFoundError,
    PipelineValueEncryptor,
    Utf8,
    WritableBuffer,
)
from hkdfguard.abstractions._streams import write_all
from hkdfguard.cache import FilePerSecretCache, InvalidSecretDataError, SecretJsonBody, SecretValueReceiver
from hkdfguard.securefile import verify_private_folder, verify_private_parent

_KEY_SEPARATOR: Final = "#"
_FILE_NAME_SEPARATOR: Final = "__"
_JSON_INDENT: Final = "  "
_SECRET_FILE_MODE: Final = 0o644
_FOLDER_MODE: Final = 0o755
_FILE_ATTRIBUTE_REPARSE_POINT: Final = 0x400
"""rw-r--r--: what each file in a tar archive is unpacked as, and what a written file is created as."""


@dataclass(frozen=True, slots=True)
class SecretRequest:
    """One secret name a :class:`SecretPipelineWriter` pulls: what to read, and the file it is written as."""

    secret_name: str
    """The name as it was given, key and all."""

    key: str | None
    """The key to read; ``None`` for the secret's whole value."""

    file_name: str
    """The file it is written as, and the name its value is bound to."""


class SecretPipelineWriter(abstractions.SecretPipelineWriter):
    """The shared plumbing of a :class:`~hkdfguard.abstractions.SecretPipelineWriter` over one secret
    store: the store's writer supplies only :meth:`_read_secret` (and, for a store with an
    asyncio-capable client, :meth:`_read_secret_async`), which reads one secret and hands its values
    to :meth:`_protect_secret` - or to a :class:`~hkdfguard.cache.SecretValueReceiver` from
    :meth:`_receiver`, for :class:`~hkdfguard.cache.SecretJsonBody` to take them out of a response
    body. Everything else - naming, grouping, encrypting, keeping and writing - is here: one file per
    secret (:meth:`write_protected_secret_files`, the folder FilePerSecretCache reads) or one JSON
    file of them all (:meth:`write_json_secrets`, the file JsonSecretsFileReadOnlyCache reads), and
    each also to a process's standard input - a tar archive of the files, or the JSON - blocking
    (``..._to_stream``) or from asyncio (``..._async``). No key ring is involved: the protector's key
    is the only one.

    A secret name is the store's name for a secret, optionally followed by :attr:`KEY_SEPARATOR` and
    a key it holds: ``"prod/app#password"`` is the password key of the secret prod/app. A name
    without one reads the store's default key, if it has one, or else the secret's whole value. The
    secrets named are grouped by the store's name, so each is read once however many of its keys are
    listed.

    A secret's file name is its name with every ``/`` and ``#`` replaced by
    :attr:`FILE_NAME_SEPARATOR` (see :meth:`get_file_name`): ``"prod/app#password"`` is written as
    prod__app__password. A name whose file name :class:`~hkdfguard.cache.FilePerSecretCache` couldn't
    read is refused. Each value is encrypted bound to its file name - ``encrypt(value, file_name)`` -
    which is the name FilePerSecretCache decrypts it under, so a renamed file fails authentication.

    So that a file name comes from only one secret name, a name is also refused if it:

    1. holds ``__`` (``a__b`` would be a__b, as ``a/b`` is);
    2. has ``_`` beside ``/`` or ``#`` (``a_/b`` and ``a/_b`` would both be a___b);
    3. has an empty part: starts or ends with ``/``, or holds ``//`` (``a//b`` would be a____b, and
       ``a/`` a__);
    4. has ``/`` or ``#`` in its key (``a#b/c`` would be a__b__c, as ``a/b#c`` is).

    A run of one ``_`` in a file name is then the name's own and a run of two is a ``/`` or ``#``.
    The one pair left is ``a/b`` (the secret at a/b) and ``a#b`` (key b of the secret a), which both
    write a__b: one writer refuses the two together, as it does any two names whose file names differ
    only in case, and :meth:`write_protected_secret_files` with ``replace_existing=False`` keeps runs
    sharing a folder from replacing each other's files.

    A secret's plaintext never becomes a ``str``: it reaches the protector as UTF-8 bytes in a
    bytearray the store's writer zeroes (the protector encrypts from a copy of its own, which it
    zeroes too), and only text is accepted - a value that isn't well-formed UTF-8 is refused, since
    the protector encrypts text. A JSON object's keys are read in place by
    :meth:`SecretJsonBody.capture_json_keys <hkdfguard.cache.SecretJsonBody.capture_json_keys>`, each
    value unescaped into a bytearray of its own that is zeroed once encrypted. The protector is the
    caller's and is never closed, so its DEK can be delivered to the host (``hkdfguard wrap``) once
    the files are written. An instance isn't thread-safe.
    """

    KEY_SEPARATOR: ClassVar[str] = _KEY_SEPARATOR
    """Separates a secret's name from the key it reads: ``"prod/app#password"``."""

    FILE_NAME_SEPARATOR: ClassVar[str] = _FILE_NAME_SEPARATOR
    """Replaces each ``/`` and ``#`` of a secret name in its file name."""

    def __init__(self, protector: PipelineValueEncryptor, secret_names: Sequence[str], is_valid_secret_name: Callable[[str], bool],
                 default_key: str | None = None, *, allow_partial: bool = False) -> None:
        """:param protector: encrypts every value read: a ``PipelineDataProtector`` or a ``PipelineAgent``. Owned by the caller: the writer never closes it.
        :param secret_names: the secrets to pull, each a name with the key to read after ``#`` if
            any. Copied: a later change to the sequence isn't seen.
        :param is_valid_secret_name: whether the store can hold a secret by a name, before any ``#``
        :param default_key: the key a name without one reads, for a store whose secrets are all sets
            of keys (HashiCorp Vault's KV); ``None`` when such a name reads the secret's whole value
        :param allow_partial: whether the secrets a pull found may be written when it found no
            value for some of them (:meth:`pull_secrets` raised :class:`KeyNotFoundError`); by default they may not
        :raises TypeError: ``protector``, ``secret_names`` or ``is_valid_secret_name`` is ``None``,
            ``secret_names`` is a ``str`` rather than a sequence of them, or holds something other
            than a ``str`` or ``None``
        :raises ValueError: ``secret_names`` is empty, or holds ``None``, a name the store can't hold
            (with a key), one whose file name isn't one FilePerSecretCache can read, or two with the
            same file name, in any case; or ``default_key`` is empty or holds ``#``
        """
        if protector is None:
            raise TypeError("protector must not be None.")
        if secret_names is None:
            raise TypeError("secret_names must not be None.")
        if isinstance(secret_names, (str, bytes)):
            raise TypeError("secret_names must be a sequence of names, not one name.")
        if is_valid_secret_name is None:
            raise TypeError("is_valid_secret_name must not be None.")
        if default_key is not None and (not isinstance(default_key, str) or not default_key or _KEY_SEPARATOR in default_key):
            raise ValueError(f"The default key '{default_key}' isn't a key.")

        self._protector = protector
        # The secrets to pull, by the store's name: each is read once, for its whole value and its keys.
        self._requests: dict[str, list[SecretRequest]] = {}
        self._add_requests(list(secret_names), is_valid_secret_name, default_key)
        # Each secret's encrypted, formatted value, by file name. File names are found ignoring case
        # on Windows and macOS, so two differing only in case are refused as one.
        self._protected_secrets = _FileNames()
        self._pulled = False
        self._allow_partial = bool(allow_partial)
        # How many of the secrets named the last pull found no value for.
        self._missing = 0

    @property
    def protected_secrets(self) -> Mapping[str, str]:
        """Every secret pulled, by file name - looked up ignoring ASCII case, as the file system may
        find it - its value encrypted and formatted. Empty until a pull completes."""
        return self._protected_secrets

    @staticmethod
    def get_file_name(secret_name: str) -> str:
        """The file a secret name is written as: the name with every ``/`` and ``#`` replaced by
        :attr:`FILE_NAME_SEPARATOR` - ``"prod/app#password"`` is prod__app__password - and the name
        its value is bound to, so the one to look it up by in FilePerSecretCache.

        :raises TypeError: ``secret_name`` is ``None``
        """
        if secret_name is None:
            raise TypeError("secret_name must not be None.")
        return secret_name.replace("/", _FILE_NAME_SEPARATOR).replace(_KEY_SEPARATOR, _FILE_NAME_SEPARATOR)

    def pull_secrets(self) -> None:
        """Reads every secret named in the constructor from the store and encrypts each value,
        keeping it in :attr:`protected_secrets` - replacing whatever an earlier pull kept. All of them
        are read before any missing one is reported. Blocks the calling thread until the store has
        answered every read.

        :raises KeyNotFoundError: a secret doesn't exist, or has no such key, or its value there is
            empty or isn't a value; every other secret is kept in :attr:`protected_secrets`, but
            the write methods refuse the incomplete set unless the writer allows partial sets
        :raises InvalidSecretDataError: a value isn't UTF-8 text, or a secret holding a JSON object
            names a key twice; nothing is kept

        Any other failure :meth:`_read_secret` raises propagates, and nothing is kept.
        """
        self._start_pull()
        pulled: dict[str, str] = {}
        for name, requests in self._requests.items():
            values: dict[str, str] = {}
            self._read_secret(name, requests, values)
            _collect(requests, values, pulled)
        self._finish_pull(pulled)

    async def pull_secrets_async(self) -> None:
        """:meth:`pull_secrets` without blocking the event loop: each read through
        :meth:`_read_secret_async`. Cancelling the task awaiting it stops the pull, keeping nothing.

        :raises KeyNotFoundError: as :meth:`pull_secrets`
        :raises InvalidSecretDataError: as :meth:`pull_secrets`
        """
        self._start_pull()
        pulled: dict[str, str] = {}
        for name, requests in self._requests.items():
            values: dict[str, str] = {}
            await self._read_secret_async(name, requests, values)
            _collect(requests, values, pulled)
        self._finish_pull(pulled)

    def write_protected_secret_files(self, folder_path: str | os.PathLike[str], *, replace_existing: bool = True) -> None:
        """Writes every secret in :attr:`protected_secrets` as a file in ``folder_path``, creating the
        folder if it doesn't exist: the file named for it, holding its encrypted, formatted value as
        UTF-8, with no byte order mark. A file already there by that name is replaced, unless
        ``replace_existing`` is false; any other file is left as it is. Every file is first written
        whole to a temporary file beside it and flushed to disk, and only then is each renamed over
        its own, so a reader never sees a file half written, and a write that fails before the
        renames - a full disk, say - leaves the folder as it was. Files are created ``rw-r--r--``
        (less whatever the umask removes), as the tar archive unpacks them, and a new folder
        ``rwxr-xr-x``. A folder that is a symbolic link or junction, or on Linux and macOS belongs to
        neither this user nor root, is refused: one planted there would redirect the writes.

        Pass ``replace_existing=False`` for a folder that more than one run, or more than one writer,
        writes into. Then nothing is written if any of the files is already there - as a file, a
        folder or a link, or differing from it only in case - so one run can't replace another's
        value: ``a/b`` (the secret at a/b) and ``a#b`` (key b of the secret a) both write ``a__b``,
        the one pair of accepted names that share a file name. A file that appears after that check
        isn't replaced either. Clear the folder before writing the next release into it.

        Only encrypted values are written, but FilePerSecretCache refuses a folder or file anyone but
        administrators and the principals it trusts can modify: write them where the deployment can
        set that. The folder must already be one only this user and administrators can change, all
        the way up: on Windows, one made directly under a drive's root usually lets every signed-in
        user modify it, and is refused.

        :param folder_path: the folder to write to, absolute or relative to the working directory
        :param replace_existing: whether a file already there by a secret's name is replaced (the
            default) or refused
        :raises TypeError: ``folder_path`` is ``None``
        :raises ValueError: ``folder_path`` is empty
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        :raises FileExistsError: ``replace_existing`` is false and a file is already there; the
            message names every one found
        :raises PermissionError: the folder is a link or junction, or another user could change it
        :raises OSError: the folder or a file couldn't be written
        """
        if folder_path is None:
            raise TypeError("folder_path must not be None.")
        if not os.fspath(folder_path):
            raise ValueError("The folder path is empty.")
        self._require_pulled()

        with _Folder(os.path.abspath(folder_path)) as folder:
            if not replace_existing:
                # Checked first, so a refused run writes nothing; the move refuses a file that
                # appears in the meantime.
                existing = sorted(entry for entry in folder.names() if entry in self._protected_secrets)
                if existing:
                    raise FileExistsError(f"'{folder.path}' already holds {', '.join(existing)}: nothing was written, since replacing a file "
                                          "isn't allowed.")
            _write_files(folder, [(name, value.encode("utf-8")) for name, value in self._protected_secrets.items()], replace=replace_existing)

    def write_json_secrets(self, file_path: str | os.PathLike[str]) -> None:
        """Writes every secret in :attr:`protected_secrets` to one JSON file at ``file_path``,
        creating its folder if it doesn't exist: a single object with a member per secret, its file
        name mapped to its encrypted, formatted value, in file-name order (ordinal), as UTF-8 without
        a byte order mark. A file already there is replaced. Each value is bound to its member's name
        - ``decrypt(value, name)`` - as it is to its file name in :meth:`write_protected_secret_files`;
        ``JsonSecretsFileReadOnlyCache`` (``hkdfguard-cache-jsonsecretsfile``) reads the file. It is
        written whole to a temporary file beside it, flushed to disk and renamed over it; its folder
        is checked and created as :meth:`write_protected_secret_files`'s is.

        The layout is .NET's ``Utf8JsonWriter``'s, indented, byte for byte: ``{``, then each member on
        a line of its own indented by two spaces - ``"name": "value"``, separated by commas - then
        ``}``, with no line ending after it, and the lines ended as the platform ends them
        (:data:`os.linesep`, as .NET's ``Environment.NewLine``); an empty object is ``{}``. Names and
        values are written as they are, unescaped but for what JSON requires: a ``+`` in a base64
        value stays ``+``.

        :param file_path: the file to write, absolute or relative to the working directory
        :raises TypeError: ``file_path`` is ``None``
        :raises ValueError: ``file_path`` is empty
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        :raises PermissionError: the folder is a link or junction, or another user could change it
        :raises OSError: the folder or the file couldn't be written
        """
        if file_path is None:
            raise TypeError("file_path must not be None.")
        if not os.fspath(file_path):
            raise ValueError("The file path is empty.")
        self._require_pulled()

        path = os.path.abspath(file_path)
        with _Folder(os.path.dirname(path)) as folder:
            _write_files(folder, [(os.path.basename(path), self._json_secrets())], replace=True)

    def write_protected_secret_files_to_stream(self, destination: BinaryDestination) -> None:
        """Writes every secret in :attr:`protected_secrets` to ``destination`` as a tar archive of
        the files :meth:`write_protected_secret_files` would write - for a remote tar to unpack, e.g.
        the stdin of ``ssh -T host sudo -n tar -x --no-same-owner -f - -C folder``. The archive is
        POSIX (:data:`tarfile.PAX_FORMAT`), which GNU tar and bsdtar (macOS, and Windows' tar.exe)
        both read: one regular file per secret, in file-name order (ordinal), mode 0644 - the values
        are encrypted, and only who may write them matters to FilePerSecretCache; with
        ``--no-same-owner`` they belong to whoever unpacks them - modified now. The archive holds
        only encrypted values, so it is built in memory and written at once. ``destination`` is
        flushed and left open: close it afterwards, so tar sees the end of its input.

        The remote tar replaces any file already there itself: there is no ``replace_existing``
        here. For the same protection, unpack into a folder just emptied, or use GNU tar's
        ``--keep-old-files``.

        :param destination: where to write the archive: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        self._require_pulled()

        write_all(destination, self._tar_secret_files())
        destination.flush()

    async def write_protected_secret_files_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_protected_secret_files_to_stream` to an asyncio stream, such as the stdin of
        :func:`asyncio.create_subprocess_exec`, drained rather than flushed, without blocking the
        event loop. Cancelling the awaiting task stops the drain.

        :param destination: where to write the archive: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        self._require_pulled()

        destination.write(self._tar_secret_files())
        await destination.drain()

    def write_json_secrets_to_stream(self, destination: BinaryDestination) -> None:
        """Writes every secret in :attr:`protected_secrets` to ``destination`` as the JSON object
        :meth:`write_json_secrets` would write, byte for byte - for a remote command to store, e.g.
        the stdin of ``ssh -T host sudo -n tee /etc/app/secrets.json``. ``destination`` is flushed
        and left open: close it afterwards, so the remote command sees the end of its input.

        :param destination: where to write the JSON: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        self._require_pulled()

        write_all(destination, self._json_secrets())
        destination.flush()

    async def write_json_secrets_async(self, destination: AsyncBinaryDestination) -> None:
        """:meth:`write_json_secrets_to_stream` to an asyncio stream, such as the stdin of
        :func:`asyncio.create_subprocess_exec`, drained rather than flushed, without blocking the
        event loop. Cancelling the awaiting task stops the drain.

        :param destination: where to write the JSON: a process's standard input
        :raises TypeError: ``destination`` is ``None``
        :raises RuntimeError: no pull has completed, or the last one left secrets missing and the
            writer doesn't allow partial sets
        """
        if destination is None:
            raise TypeError("destination must not be None.")
        self._require_pulled()

        destination.write(self._json_secrets())
        await destination.drain()

    def close(self) -> None:
        """Releases the writer's connection to the store; the default has none. Safe to call more
        than once. The protector is the caller's, and is left open."""

    @abstractmethod
    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        """Reads the one secret named ``name`` and encrypts the value each of ``requests`` asks for
        into ``values``, by its file name - with :meth:`_protect_secret`, or through a
        :meth:`_receiver` - or returns without doing so if it doesn't exist. Any other failure should
        raise. A request left out of ``values`` is reported missing.

        :param name: the store's name for the secret, before any ``#``
        :param requests: what to read from it: its whole value, a key, or both
        :param values: receives each value encrypted, by file name
        """

    async def _read_secret_async(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        """:meth:`_read_secret` without blocking the event loop, for :meth:`pull_secrets_async`. The
        default runs _read_secret in a worker thread (:func:`asyncio.to_thread`) on a mapping of its
        own, copied into ``values`` once it returns; a store with an asyncio-capable client
        overrides it. Python can't interrupt a thread, so a read whose pull was cancelled runs on to
        its end, and what it encrypted is dropped.
        """
        read: dict[str, str] = {}
        await asyncio.to_thread(self._read_secret, name, requests, read)
        values.update(read)

    def _receiver(self, requests: Sequence[SecretRequest], values: MutableMapping[str, str], *, binary: str | None = None) -> SecretValueReceiver:
        """A :class:`~hkdfguard.cache.SecretValueReceiver` that encrypts what
        :class:`~hkdfguard.cache.SecretJsonBody` takes out of a response body into ``values``: a text
        property's value (and its JSON object's keys) as :meth:`_protect_secret` does, and each key
        :meth:`SecretJsonBody.capture_keys <hkdfguard.cache.SecretJsonBody.capture_keys>` hands over
        that one of ``requests`` asks for. Every buffer it is handed is zeroed.

        :param binary: what a binary property is called, to refuse its value with: the protector
            encrypts text, so a binary value - which can be anything - is refused rather than
            written altered. ``None`` for a store with none, whose receiver is never handed one.
        """
        return _Receiver(self, requests, values, binary)

    def _protect_secret(self, secret: Buffer, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        """Encrypts a secret's whole value into ``values`` for each of ``requests`` without a key,
        and, when it is a JSON object, the value of each requested key it holds (see
        :meth:`_protect_keys`), by file name. An empty secret holds nothing. ``secret`` is read, never
        written: it is the caller's to zero.

        :raises InvalidSecretDataError: the secret isn't UTF-8 text, or is a JSON object holding a
            key more than once
        """
        if memoryview(secret).nbytes == 0:
            return

        for request in requests:
            if request.key is None:
                values[request.file_name] = self._protect(secret, request.file_name)

        if any(request.key is not None for request in requests):
            self._protect_keys(secret, requests, values)

    def _protect_keys(self, json: Buffer, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        """When ``json`` is exactly one JSON object, encrypts the value of each key of ``requests``
        it holds into ``values``, by file name: a string as its text, a number, true or false as its
        JSON text. A null, object, array or empty value is left out, and anything that isn't one JSON
        object - plain text that merely starts like JSON included - holds no keys. Every value is
        unescaped into a bytearray of its own (:meth:`SecretJsonBody.capture_json_keys
        <hkdfguard.cache.SecretJsonBody.capture_json_keys>`), zeroed once encrypted.

        :raises InvalidSecretDataError: the object holds a key more than once, or a requested key's
            value isn't UTF-8 text
        """
        SecretJsonBody.capture_json_keys(json, _Receiver(self, requests, values, None))

    def _protect(self, plaintext: Buffer, file_name: str) -> str:
        """Encrypts ``plaintext``'s UTF-8 bytes bound to ``file_name``. ``plaintext`` is the caller's
        to zero; the protector encrypts from a copy of its own, which it zeroes.

        :returns: the encrypted, formatted value
        :raises InvalidSecretDataError: ``plaintext`` isn't UTF-8 text, which the protector can't
            encrypt as it is
        """
        # Decoding would replace every invalid sequence, so a binary value would be written altered.
        if not Utf8.is_valid(plaintext):
            raise InvalidSecretDataError("The secret isn't UTF-8 text: the pipeline protector encrypts text.")
        return self._protector.encrypt(plaintext, file_name)

    def _require_pulled(self) -> None:
        if not self._pulled:
            raise RuntimeError("No secrets have been pulled: call pull_secrets first.")
        if self._missing and not self._allow_partial:
            raise RuntimeError(f"The last pull found no value for {self._missing} of the secrets named, so the set is incomplete and isn't "
                               "written: a host would run with some secrets missing. Fix the store and pull again, or make the writer with "
                               "allow_partial=True to deliver what was found.")

    def _sorted_secrets(self) -> list[tuple[str, str]]:
        # In file-name order: ordinal, as .NET's StringComparer.Ordinal sorts them (file names are ASCII).
        return sorted(self._protected_secrets.items())

    def _json_secrets(self) -> bytearray:
        # Utf8JsonWriter's indented layout, with relaxed escaping (UnsafeRelaxedJsonEscaping).
        members = [f"{_JSON_INDENT}{_json_string(name)}: {_json_string(value)}" for name, value in self._sorted_secrets()]
        text = "{" + os.linesep + ("," + os.linesep).join(members) + os.linesep + "}" if members else "{}"
        return bytearray(text.encode("utf-8"))

    def _tar_secret_files(self) -> bytearray:
        archive = io.BytesIO()
        # A float: tarfile then gives each entry a PAX header recording it to the microsecond, as
        # .NET's PaxTarEntry does, rather than falling back to a plain ustar header.
        modified = time.time()
        with tarfile.open(fileobj=archive, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for file_name, value in self._sorted_secrets():
                contents = value.encode("utf-8")
                entry = tarfile.TarInfo(file_name)
                entry.type = tarfile.REGTYPE
                entry.size = len(contents)
                entry.mode = _SECRET_FILE_MODE
                entry.mtime = modified
                tar.addfile(entry, io.BytesIO(contents))
        return bytearray(archive.getbuffer())

    def _start_pull(self) -> None:
        self._protected_secrets.clear()
        self._pulled = False
        self._missing = 0

    def _finish_pull(self, pulled: dict[str, str]) -> None:
        for file_name, value in pulled.items():
            self._protected_secrets.put(file_name, value)
        self._pulled = True

        missing = [request.secret_name for requests in self._requests.values() for request in requests if request.file_name not in pulled]
        self._missing = len(missing)
        if missing:
            raise KeyNotFoundError(f"The secret store holds no value for: {', '.join(missing)}.")

    def _add_requests(self, secret_names: list[str], is_valid_secret_name: Callable[[str], bool], default_key: str | None) -> None:
        if not secret_names:
            raise ValueError("No secrets are named.")

        file_names: set[str] = set()
        for secret_name in secret_names:
            if secret_name is None:
                raise ValueError("A secret name is None.")
            if not isinstance(secret_name, str):
                raise TypeError("Every secret name must be a str.")

            name, separator, key_part = secret_name.partition(_KEY_SEPARATOR)
            key = key_part if separator else default_key
            file_name = self.get_file_name(secret_name)
            if not name or not is_valid_secret_name(name) or key == "":
                raise ValueError(f"'{secret_name}' isn't a secret name this store can hold, with a key after '{_KEY_SEPARATOR}' if any.")
            reason = _ambiguous_file_name_reason(secret_name, name, key_part if separator else None)
            if reason is not None:
                raise ValueError(f"'{secret_name}' {reason}, so its file name '{file_name}' could also be another secret's.")
            if not FilePerSecretCache.is_valid_name(file_name):
                raise ValueError(f"'{secret_name}' can't be written as a file: its file name '{file_name}' must be "
                                 f"1-{FilePerSecretCache.MAX_NAME_LENGTH} ASCII letters, digits, '-', '_' and '.', neither starting nor ending "
                                 "with '.', and not a Windows device name (CON, PRN, AUX, NUL, COM0-9, LPT0-9).")
            # File names are ASCII, so lower() folds exactly their ASCII case.
            if file_name.lower() in file_names:
                raise ValueError(f"'{secret_name}' would be written as '{file_name}', as another secret named is.")
            file_names.add(file_name.lower())

            self._requests.setdefault(name, []).append(SecretRequest(secret_name, key, file_name))


def _ambiguous_file_name_reason(secret_name: str, name: str, key: str | None) -> str | None:
    """Why ``secret_name``'s file name could be another secret name's too, or ``None`` if it can't.
    Each ``/`` and ``#`` becomes ``__``, so with these refused a run of one ``_`` in a file name is
    the name's own and a run of two is a separator (pipeline-names-and-template-escapes-v1 §4.2).
    ``key`` is the key written in the name, ``None`` when it names none: the default key is never
    checked here."""
    if _FILE_NAME_SEPARATOR in secret_name:
        return f"holds '{_FILE_NAME_SEPARATOR}', which is what '/' and '{_KEY_SEPARATOR}' become"
    for pair in ("_/", "/_", "_#", "#_"):
        if pair in secret_name:
            return f"has '_' beside '/' or '{_KEY_SEPARATOR}' ('{pair}')"
    if name.startswith("/") or name.endswith("/") or "//" in name:
        return "has an empty part: it starts or ends with '/', or holds '//'"
    if key is not None and ("/" in key or _KEY_SEPARATOR in key):
        return f"has '/' or '{_KEY_SEPARATOR}' in its key"
    return None


def _make_folders(path: str) -> None:
    # os.makedirs gives its mode to the last folder only: the ones above it would take the umask's, and
    # one that leaves the group's write permission (002) would have the folder just created refused.
    above = os.path.dirname(path)
    if above != path and not os.path.exists(above):
        _make_folders(above)
    try:
        os.mkdir(path, _FOLDER_MODE)
    except OSError:
        if not os.path.isdir(path):
            raise


class _Folder:
    """A folder the writer writes into, checked once and then written through. On Linux and macOS it is
    opened (``O_DIRECTORY | O_NOFOLLOW``) and every file is created, renamed and removed relative to
    that descriptor, so the folder checked is the one written, whatever happens to its path meanwhile.
    Windows has no such calls, so its path is used, in extended-length form.

    Refused: a folder that is a symbolic link or junction - one planted there would send the writes
    elsewhere - and one anyone but the current user and administrators could change, or swap for
    another (:func:`hkdfguard.securefile.verify_private_folder`): on Linux and macOS owned by someone
    else, writable by its group or others, or under a folder that is, a root-owned sticky one such as
    /tmp aside; on Windows by its owner and access control list, and those of the folders above it. A
    folder that doesn't exist is created ``rwxr-xr-x`` (less the umask), once the folders above it that do
    exist have passed."""

    def __init__(self, path: str) -> None:
        """:param path: the folder, absolute
        :raises PermissionError: it is a link, or someone else could change it
        :raises NotADirectoryError: it isn't a folder
        :raises OSError: it couldn't be created or opened
        """
        self.path = path
        self._fd: int | None = None
        if not os.path.lexists(_extended_length(path)):
            # Before anything is made: through a link of someone else's, folders would be created wherever it leads.
            verify_private_parent(path)
            _make_folders(path)
        if sys.platform == "win32":
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError(f"'{path}' is a link or junction: the secrets are written only into a folder itself.")
            if not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError(f"'{path}' isn't a folder.")
            verify_private_folder(path)
            return
        try:
            self._fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as error:
            if os.path.islink(path):
                raise PermissionError(f"'{path}' is a symbolic link: the secrets are written only into a folder itself.") from error
            raise
        try:
            info = os.fstat(self._fd)
            if info.st_uid not in {os.geteuid(), 0}:
                raise PermissionError(f"'{path}' belongs to another user (uid {info.st_uid}), who could replace the secrets' files: "
                                      "write them into a folder of this user's or root's.")
            # Checked once open, so that what the path names then is known to be the folder opened.
            if not os.path.samestat(os.stat(verify_private_folder(path)), info):
                raise PermissionError(f"'{path}' was replaced while it was opened: nothing was written.")
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> _Folder:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def names(self) -> list[str]:
        """The names of the entries in the folder."""
        return os.listdir(self._fd if self._fd is not None else _extended_length(self.path))

    def stage(self, data: Buffer) -> str:
        """Writes ``data`` to a new file in the folder, flushed to disk, and returns its name: a short
        random one starting with ``.``, which FilePerSecretCache never reads, so a name near the file
        system's limit still has room for it. Created exclusively, never through a link, and removed
        if writing it fails."""
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        while True:
            temporary = f".{secrets.token_hex(16)}.tmp"
            try:
                descriptor = self._open(temporary, flags)
                break
            except FileExistsError:
                continue
        try:
            with os.fdopen(descriptor, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
        except BaseException:
            self.discard(temporary)
            raise
        return temporary

    def commit(self, temporary: str, name: str, *, replace: bool) -> None:
        """Moves the staged file ``temporary`` to ``name``. With ``replace``, it renames over whatever
        is there (atomic on one file system); without, it refuses anything already there - a file, a
        folder, a link, dangling or not - with :class:`FileExistsError`, even one that appeared after
        the caller checked. On Windows ``os.rename`` already refuses an existing destination; on Linux
        and macOS a rename never does, so the file is hard-linked at ``name`` - which fails,
        atomically, if any entry is there - and then unlinked from ``temporary``."""
        try:
            if self._fd is not None:
                if replace:
                    os.replace(temporary, name, src_dir_fd=self._fd, dst_dir_fd=self._fd)
                else:
                    os.link(temporary, name, src_dir_fd=self._fd, dst_dir_fd=self._fd, follow_symlinks=False)
                    os.remove(temporary, dir_fd=self._fd)
                return
            source, destination = (_extended_length(os.path.join(self.path, entry)) for entry in (temporary, name))
            if replace:
                os.replace(source, destination)
            else:
                os.rename(source, destination)
        except FileExistsError as error:
            shown = os.path.join(self.path, name)
            raise FileExistsError(error.errno, f"'{shown}' appeared while the secrets were written: nothing replaces it, "
                                  "since replacing a file isn't allowed.", shown) from error

    def discard(self, temporary: str) -> None:
        """Removes the staged file ``temporary``, if it is still there."""
        with contextlib.suppress(OSError):
            if self._fd is not None:
                os.remove(temporary, dir_fd=self._fd)
            else:
                os.remove(_extended_length(os.path.join(self.path, temporary)))

    def _open(self, name: str, flags: int) -> int:
        if self._fd is not None:
            return os.open(name, flags, _SECRET_FILE_MODE, dir_fd=self._fd)
        return os.open(_extended_length(os.path.join(self.path, name)), flags, _SECRET_FILE_MODE)


def _write_files(folder: _Folder, files: Sequence[tuple[str, Buffer]], *, replace: bool) -> None:
    """Writes each ``(name, data)`` of ``files`` into ``folder`` whole or not at all: every one staged
    and flushed to disk first, then each moved to its name. A failure while staging - a full disk, say
    - removes every staged file and leaves the folder as it was. Only the moves, which seldom fail,
    can leave part of the set moved (``replace=False`` refusing a file that appeared, say)."""
    staged: list[tuple[str, str]] = []
    try:
        for name, data in files:
            staged.append((folder.stage(data), name))
        while staged:
            temporary, name = staged[0]
            folder.commit(temporary, name, replace=replace)
            staged.pop(0)
    finally:
        for temporary, _ in staged:
            folder.discard(temporary)


def _extended_length(path: str, platform: str = sys.platform) -> str:
    """On Windows, ``path`` (absolute and normalized) in its extended-length form (``\\\\?\\C:\\...``,
    ``\\\\?\\UNC\\server\\share\\...``), so a file name at the file system's limit can be written in a
    folder whose path takes it past MAX_PATH even where long paths aren't enabled, as .NET writes it.
    Elsewhere, and for a path already in that form or a device path, ``path`` itself."""
    if platform != "win32" or path.startswith(("\\\\?\\", "\\\\.\\")):
        return path
    if path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + path[2:]
    return "\\\\?\\" + path


def _json_string(text: str) -> str:
    # A JSON string escaping only what JSON requires - '"', backslash and control characters - and
    # writing anything else as it is, non-ASCII as UTF-8, as .NET's relaxed escaping does.
    return json.dumps(text, ensure_ascii=False)


def _collect(requests: Sequence[SecretRequest], values: Mapping[str, str], pulled: dict[str, str]) -> None:
    # What one read encrypted for the requests it was made for, and nothing else it may have added.
    for request in requests:
        value = values.get(request.file_name)
        if value is not None:
            pulled[request.file_name] = value


class _FileNames(Mapping[str, str]):
    """The protected secrets by file name, looked up ignoring ASCII case - file names are ASCII - and
    listed as they were spelled."""

    __slots__ = ("_entries",)

    def __init__(self) -> None:
        self._entries: dict[str, tuple[str, str]] = {}

    def __getitem__(self, file_name: str) -> str:
        if not isinstance(file_name, str):
            raise KeyError(file_name)
        return self._entries[file_name.lower()][1]

    def __iter__(self) -> Iterator[str]:
        return (file_name for file_name, _ in self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def __repr__(self) -> str:
        return f"{type(self).__name__}({dict(self.items())!r})"

    def put(self, file_name: str, value: str) -> None:
        self._entries[file_name.lower()] = (file_name, value)

    def clear(self) -> None:
        self._entries.clear()


class _Receiver:
    """A :class:`~hkdfguard.cache.SecretValueReceiver` encrypting what it is handed for the requests
    of one read into that read's values. Zeroes every buffer it is handed."""

    __slots__ = ("_binary", "_requests", "_values", "_writer")

    def __init__(self, writer: SecretPipelineWriter, requests: Sequence[SecretRequest], values: MutableMapping[str, str], binary: str | None) -> None:
        self._writer = writer
        self._requests = requests
        self._values = values
        self._binary = binary

    def set_bytes(self, plaintext: WritableBuffer) -> None:
        # Only a binary property's value is handed over this way.
        ArrayUtility.zero_memory(plaintext)
        what = "A binary value" if self._binary is None else f"A {self._binary}"
        raise InvalidSecretDataError(f"{what} can't be protected: the pipeline protector encrypts text.")

    def set_bytes_with_json_keys(self, plaintext: WritableBuffer) -> None:
        try:
            self._writer._protect_secret(plaintext, self._requests, self._values)
        finally:
            ArrayUtility.zero_memory(plaintext)

    def set_key_bytes(self, key: str, plaintext: WritableBuffer) -> None:
        try:
            request = next((r for r in self._requests if r.key == key), None)
            if request is not None and memoryview(plaintext).nbytes > 0:
                self._values[request.file_name] = self._writer._protect(plaintext, request.file_name)
        finally:
            ArrayUtility.zero_memory(plaintext)
