"""The pipeline agent."""

from __future__ import annotations

import os
import platform
import socket
import sys
import threading
from collections.abc import Buffer, Iterator
from concurrent.futures import Future
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import ClassVar, Final

from hkdfguard.abstractions import (
    AeadAlgorithm,
    ArrayUtility,
    EncryptedFormatProvider,
    KeyVersions,
    ObjectClosedError,
    PipelineValueEncryptor,
    PlatformNotSupportedError,
    ProtectedConfigurationPurpose,
    ServiceNames,
    Utf8,
)
from hkdfguard.abstractions._interfaces import _Closable
from hkdfguard.cryptoprovider.pipelineagent._errors import PipelineAgentError
from hkdfguard.cryptoprovider.pipelineagent._release import Release, read_release
from hkdfguard.cryptoprovider.pipelineagent._tool import run
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.diagnostics import AttributeNames, HkdfGuardTelemetry, SpanNames

_AGENT_VARIABLE: Final = "HKDFGUARD_PIPELINE_AGENT="
"""What start prints the agent's socket after."""

_TOOL_ALGORITHMS: Final = {AeadAlgorithm.AES_256_GCM: "aesgcm256", AeadAlgorithm.CHACHA20_POLY1305: "chachapoly"}

# How long each call may take, in seconds, before the tool is taken to have hung.
_CALL_TIMEOUT: Final = 60.0
_STOP_TIMEOUT: Final = 30.0
_EXPORT_TIMEOUT: Final = 300.0  # it seals and signs for every host


class PipelineAgent(PipelineValueEncryptor, _Closable):
    """A running ``hkdfguard-pipeline`` agent, holding one DEK that never enters this process. Every
    pipeline secret writer takes one where it takes a ``PipelineDataProtector``::

        with PipelineAgent("com.company.orders", "deploy/hosts.toml", 3, AeadAlgorithm.AES_256_GCM) as agent:
            with AwsSecretsManagerSecretPipelineWriter(agent, ["prod/orders#db-password"]) as writer:
                writer.pull_secrets()
                writer.write_json_secrets("out/secrets.json")
            release = agent.export_sealed("out/release", expires_in=timedelta(minutes=15), signing_key_file="signer.key")
        # Deliver secrets.json, and each release.hosts[i].envelope_file to its host, for
        # hkdfguard wrap --dek-envelope-file.

    Write the encrypted secrets before exporting: the agent ends with its one export, so nothing can be
    encrypted under that DEK afterwards. Leaving the ``with`` block without exporting ends the agent too,
    and wipes the DEK. It is safe to use from several threads. In asyncio code, make, export and close it with
    :func:`asyncio.to_thread`: each runs the tool, and blocks until it answers. So does :meth:`encrypt`,
    for a few milliseconds.

    **Requirements.** The tool runs on Linux only. The agent needs 4 MiB of lockable memory
    (``ulimit -l``), and a folder for its socket that only this user or root can change, all the way up:
    ``$XDG_RUNTIME_DIR``, or ``agent_folder``. Nothing beneath ``/tmp`` will do.

    **What is exposed.** A value goes to the tool on its standard input, never as an argument, and the
    tool is given none of this process's environment but ``PATH``, ``HOME``, ``LANG`` and ``TZ``, so no
    cloud, vault or CI credential reaches it. A secret's name - the identifier its value is bound to - is
    an argument, which every account on the machine may be able to read while the call runs, and the
    release's ``manifest.json`` lists every name. Don't put anything secret in a name.

    While the agent runs, any process of the same user can use it: to encrypt a value, to end it, or to
    export it, though only to the hosts pinned when it started. None can read its DEK. If this process
    ends without closing or exporting it, the agent stays until its lifetime runs out or the CI runner
    ends the job's processes, and then wipes the DEK.
    """

    DEFAULT_TOOL_PATH: ClassVar[str] = "/usr/local/bin/hkdfguard-pipeline"
    """Where the native library's documentation installs the tool."""

    DEFAULT_LIFETIME: ClassVar[timedelta] = timedelta(hours=1)

    MIN_LIFETIME: ClassVar[timedelta] = timedelta(minutes=1)
    """The shortest an agent, or an envelope, may live."""

    MAX_LIFETIME: ClassVar[timedelta] = timedelta(hours=24)
    """The longest an agent, or an envelope, may live."""

    MAX_PLAINTEXT_LENGTH: ClassVar[int] = 1 << 20
    """The longest value the tool encrypts, in bytes. The format provider's own limit is usually far
    lower: about 3 KB for :class:`~hkdfguard.dataencryptionkey.DefaultFormatProvider`'s default."""

    def __init__(self, service_name: str, hosts_file: str | os.PathLike[str], key_version: int, algorithm: AeadAlgorithm, *,
                 format_provider: EncryptedFormatProvider | None = None, tool_path: str | os.PathLike[str] = DEFAULT_TOOL_PATH,
                 agent_folder: str | os.PathLike[str] | None = None, lifetime: timedelta = DEFAULT_LIFETIME) -> None:
        """Has the tool check the hosts file and every key it pins, generate a DEK in a new agent
        process, and leave it running. Interrupted (Ctrl-C) while the tool starts the agent, this waits
        for the tool and ends the agent before it raises.

        :param service_name: the native service whose hosts receive the DEK
        :param hosts_file: the ``hosts.toml`` naming each host the DEK may be sealed to, with its pinned
            delivery key fingerprint. Keep it in the repository, changed only through review: it decides
            who can read the release. The tool refuses one that anyone but this user or root can change
        :param key_version: stamped on every value: the version each host registers the DEK's key file
            under. 0 to 2^31-1
        :param algorithm: the one algorithm the DEK is used with, which each host must configure for its
            key file
        :param format_provider: the one the hosts read values with. Every value the tool returns is
            parsed with it, so one no host could read - one over its length limit - fails here instead.
            ``None`` is a ``DefaultFormatProvider()``
        :param tool_path: the full path of ``hkdfguard-pipeline``. It is never looked up on ``PATH``,
            since whatever runs is given the secrets
        :param agent_folder: an existing folder for the agent's socket. ``None`` is ``$XDG_RUNTIME_DIR``
        :param lifetime: how long the agent may live before it wipes the DEK and ends by itself: whole
            seconds, :attr:`MIN_LIFETIME` to :attr:`MAX_LIFETIME`
        :raises PlatformNotSupportedError: this isn't Linux; use ``hkdfguard-cryptoprovider-managed``
        :raises TypeError: a required argument is ``None``, or ``key_version`` isn't an int
        :raises ValueError: an argument the tool isn't run with
        :raises FileNotFoundError: the tool isn't there
        :raises PipelineToolError: the tool refused
        :raises PipelineAgentError: it didn't say where its agent is
        :raises TimeoutError: it didn't answer
        """
        if platform.system() != "Linux":  # not sys.platform, which has mypy skip the rest elsewhere
            raise PlatformNotSupportedError("hkdfguard-pipeline runs on Linux only: use hkdfguard-cryptoprovider-managed.")
        ServiceNames.require_valid(service_name, "service_name")
        KeyVersions.require_valid(key_version, "key_version")
        if key_version < 0:
            raise ValueError(f"key_version must be between 0 and {KeyVersions.MAX_VALUE}; it is {key_version}.")
        if not isinstance(algorithm, AeadAlgorithm):
            raise ValueError(f"{algorithm!r} is not a supported AEAD algorithm.")
        ttl = _whole_seconds(lifetime, "lifetime")
        self._tool = os.fspath(tool_path)
        if not os.path.isabs(self._tool):
            raise ValueError("tool_path must be a full path.")
        folder = os.environ.get("XDG_RUNTIME_DIR") if agent_folder is None else os.fspath(agent_folder)
        if not folder:
            raise ValueError("There is no $XDG_RUNTIME_DIR here: set agent_folder to a folder only this user can change, not beneath /tmp.")
        hosts = _full_path(hosts_file, "hosts_file")
        self._key_version = key_version
        self._algorithm = algorithm
        self._format_provider = DefaultFormatProvider() if format_provider is None else format_provider
        self._gate = _Gate()
        self._ended = False  # exported or closed; read and written inside the gate
        # Sealed, never plain: the agent then refuses to export the DEK in plaintext to anyone.
        self._start(["--service-name", service_name, "--export", "sealed", "--hosts", hosts,
                     "--ttl", ttl, "--agent-dir", os.path.abspath(folder)])

    def _start(self, arguments: list[str | bytes]) -> None:
        # Killed part-way, start could leave behind an agent nobody knows the socket of. So it runs in
        # a thread, which no KeyboardInterrupt reaches, and in a process group no Ctrl-C does.
        started: Future[str] = Future()

        def start() -> None:
            try:
                started.set_result(_socket_path(run(self._tool, "start", arguments, timeout=_CALL_TIMEOUT, own_process_group=True)))
            except BaseException as error:  # handed to the thread waiting for it
                started.set_exception(error)

        threading.Thread(target=start, name="hkdfguard-pipeline start").start()
        try:
            self._socket = started.result()
        except BaseException as error:
            # exception() waits for the tool. With none, it was this thread that was interrupted.
            if started.exception() is None:
                self._socket = started.result()
                self.close()
            raise error

    @property
    def key_version(self) -> int:
        """The version stamped on every value, which each host's ``KeyFiles`` entry must name."""
        return self._key_version

    @property
    def algorithm(self) -> AeadAlgorithm:
        """The one algorithm the DEK is used with, which each host's ``KeyFiles`` entry must name."""
        return self._algorithm

    def encrypt(self, plaintext: str | Buffer, secret_identifier: str) -> str:
        """Has the agent encrypt ``plaintext`` bound to ``secret_identifier``, which is an argument of
        the tool's: see the class. A buffer is written to the tool from where it lies; a ``str`` from a
        bytearray that is zeroed afterwards.

        :raises TypeError: ``plaintext`` is neither a ``str`` nor a buffer
        :raises ValueError: ``secret_identifier`` is empty, not valid UTF-16 or holds a NUL;
            ``plaintext`` isn't text (see :class:`~hkdfguard.abstractions.PipelineValueEncryptor`) or is
            over :attr:`MAX_PLAINTEXT_LENGTH` bytes; or, as an
            :class:`~hkdfguard.abstractions.EncryptedFormatError`, no host could read the value
        :raises ObjectClosedError: the agent has been exported or closed
        :raises PipelineToolError: the tool refused, as it does once the agent's lifetime has run out
        :raises PipelineAgentError: the tool printed something else
        :raises TimeoutError: the tool didn't answer
        """
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.PROTECTOR_ENCRYPT, lambda: [secret_identifier]) as span:
            ProtectedConfigurationPurpose.for_key(secret_identifier)  # the tool derives the purpose; this is for its checks
            if "\0" in secret_identifier:
                raise ValueError("The configuration key must not hold a NUL.")
            encoded = Utf8.encode(plaintext) if isinstance(plaintext, str) else None
            try:
                with _bytes_of(plaintext if encoded is None else encoded) as view:
                    if telemetry.sensitive_logging_enabled:
                        # What len() gives for the text: every byte but a continuation byte.
                        length = len(plaintext) if isinstance(plaintext, str) else sum(1 for b in view if b & 0xC0 != 0x80)
                        telemetry.log_sensitive_operation(span, SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                                                          {AttributeNames.NAME: str(secret_identifier), AttributeNames.PLAINTEXT_LENGTH: length})
                    if len(view) > self.MAX_PLAINTEXT_LENGTH:
                        raise ValueError(f"The value is {len(view)} bytes, over the tool's limit of {self.MAX_PLAINTEXT_LENGTH}.")
                    if encoded is None and not Utf8.is_valid(view):
                        raise ValueError("The plaintext isn't well-formed UTF-8: a pipeline encrypts text.")
                    return self._encrypt(view, secret_identifier)
            finally:
                ArrayUtility.zero_memory(encoded)

    def _encrypt(self, plaintext: memoryview, secret_identifier: str) -> str:
        with self._gate.shared():
            self._require_running()
            # The name as UTF-8 whatever the locale, as the host reads it.
            output = run(self._tool, "encrypt", ["--agent", self._socket, "--secret-name", bytes(Utf8.encode(secret_identifier)),
                                                 "--purpose", "configuration", "--algorithm", _TOOL_ALGORITHMS[self._algorithm],
                                                 "--key-version", str(self._key_version), "--value-stdin"],
                         timeout=_CALL_TIMEOUT, stdin=plaintext)
        formatted = output.removesuffix("\n")
        value = self._format_provider.parse(formatted)
        # nonce(12) || ciphertext || tag(16), in base64, whose padding tells apart lengths that take as many characters.
        length = len(value.value) // 4 * 3 - value.value.count(b"=")
        if value.key_version != self._key_version or length != 12 + len(plaintext) + 16:
            raise PipelineAgentError("hkdfguard-pipeline encrypt printed something other than this value, encrypted.")
        return formatted

    def export_sealed(self, folder: str | os.PathLike[str], *, expires_in: timedelta, signing_key_file: str | os.PathLike[str] | None = None,
                      signer_public_key_file: str | os.PathLike[str] | None = None) -> Release:
        """Has the agent seal the DEK to every host pinned when it started, and end, wiping it. Write the
        encrypted secrets first: every later call but :meth:`close` raises :class:`ObjectClosedError`.

        A refusal, such as a signing key the tool can't read, leaves the agent running, so the call can be
        made again. Where the tool failed after sealing, writing the envelopes, its message says the agent
        has ended: start again with a new one.

        :param folder: made by the tool, in a folder that exists; it must not exist itself
        :param expires_in: how long each host may still accept its envelope: whole seconds,
            :attr:`MIN_LIFETIME` to :attr:`MAX_LIFETIME`. Keep it at or below the hosts'
            ``max_envelope_lifetime_seconds``, an hour by default
        :param signing_key_file: the ML-DSA-87 signing key that ``hkdfguard signer-key create`` made. The
            agent opens it itself: the key never reaches this process. Give this or
            ``signer_public_key_file``, not both
        :param signer_public_key_file: the public key of a signer outside the pipeline, such as a KMS or
            HSM. The envelopes are then written unsigned, each with its ``message_file`` and ``mu_file``:
            sign either, and complete the envelope with ``hkdfguard attach-signature`` before it expires
        :raises ValueError: an argument the tool isn't run with
        :raises ObjectClosedError: the agent has been exported or closed
        :raises PipelineToolError: the tool refused
        :raises PipelineAgentError: the DEK was sealed, but the release can't be used
        :raises TimeoutError: the tool didn't answer; close the agent
        """
        seconds = _whole_seconds(expires_in, "expires_in")
        path = _full_path(folder, "folder")
        if (signing_key_file is None) == (signer_public_key_file is None):
            raise ValueError("Give exactly one of signing_key_file and signer_public_key_file.")
        if signing_key_file is not None:
            signer = ["--sign-key", _full_path(signing_key_file, "signing_key_file")]
        else:
            assert signer_public_key_file is not None
            signer = ["--unsigned", "--signer-public-key", _full_path(signer_public_key_file, "signer_public_key_file")]
        with self._gate.exclusive():
            self._require_running()
            run(self._tool, "export", ["--agent", self._socket, "--out", path, "--expires-in", seconds, *signer], timeout=_EXPORT_TIMEOUT)
            self._ended = True
        return read_release(Path(path), signed=signing_key_file is not None)

    def close(self) -> None:
        """Ends the agent, which wipes the DEK and exports nothing. After :meth:`export_sealed`, or a
        second time, it does nothing. It waits for the calls under way. When it fails the agent may still
        be running, until its lifetime ends; it can be called again.

        :raises PipelineToolError: the tool refused
        :raises TimeoutError: the tool didn't answer
        """
        with self._gate.exclusive():
            if self._ended:
                return
            try:
                run(self._tool, "stop", ["--agent", self._socket], timeout=_STOP_TIMEOUT)
            except (PipelineAgentError, OSError):  # a TimeoutError is an OSError
                if not self._gone():
                    raise
            self._ended = True

    def _gone(self) -> bool:
        """Whether nothing listens on the agent's socket: it ended by itself, or was killed."""
        if sys.platform == "win32":  # for mypy: it has no Unix sockets there
            return False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(1)
            try:
                connection.connect(self._socket)
            except (FileNotFoundError, ConnectionRefusedError):
                return True
            except OSError:
                return False
        return False

    def _require_running(self) -> None:
        if self._ended:
            raise ObjectClosedError("This pipeline agent has been exported or closed.")

    def __repr__(self) -> str:
        return f"PipelineAgent(key_version={self._key_version}, algorithm={self._algorithm.name})"


class _Gate:
    """Lets encryptions run side by side, and an export or a close only once those under way are done."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._sharing = 0
        self._excluding = False

    @contextmanager
    def shared(self) -> Iterator[None]:
        with self._changed:
            self._changed.wait_for(lambda: not self._excluding)
            self._sharing += 1
        try:
            yield
        finally:
            with self._changed:
                self._sharing -= 1
                self._changed.notify_all()

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        with self._changed:
            self._changed.wait_for(lambda: not self._excluding)
            self._excluding = True  # from here no new encryption starts
        try:
            with self._changed:
                self._changed.wait_for(lambda: self._sharing == 0)
            yield
        finally:
            with self._changed:
                self._excluding = False
                self._changed.notify_all()


def _socket_path(output: str) -> str:
    path = output.removesuffix("\n").removeprefix(_AGENT_VARIABLE)
    if not output.startswith(_AGENT_VARIABLE) or not os.path.isabs(path) or "\n" in path:
        raise PipelineAgentError("hkdfguard-pipeline start didn't print its agent's socket, so an agent may be left running until its lifetime ends.")
    return path


def _bytes_of(plaintext: object) -> memoryview:
    """``plaintext``'s bytes, as a flat view of them where they lie."""
    if not isinstance(plaintext, Buffer):
        raise TypeError("plaintext must be a str or a buffer of UTF-8 bytes.")
    return memoryview(plaintext).cast("B")


def _whole_seconds(duration: timedelta, name: str) -> str:
    """``duration`` as the tool takes one."""
    if not isinstance(duration, timedelta):
        raise TypeError(f"{name} must be a timedelta.")
    if not PipelineAgent.MIN_LIFETIME <= duration <= PipelineAgent.MAX_LIFETIME or duration.microseconds != 0:
        raise ValueError(f"{name} must be whole seconds between {PipelineAgent.MIN_LIFETIME} and {PipelineAgent.MAX_LIFETIME}; it is {duration}.")
    return str(duration // timedelta(seconds=1))


def _full_path(path: str | os.PathLike[str], name: str) -> str:
    text = os.fspath(path)
    if not text:
        raise ValueError(f"{name} must not be empty.")
    return os.path.abspath(text)
