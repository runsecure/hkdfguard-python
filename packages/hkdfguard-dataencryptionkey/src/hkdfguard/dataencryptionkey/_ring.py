"""Data encryption keys, the versioned key ring, and its data protectors."""

from __future__ import annotations

import contextlib
import logging
import os
import threading
import time
import weakref
from collections.abc import Buffer, Callable, Collection
from datetime import timedelta
from types import TracebackType
from typing import Final, Self

from hkdfguard import abstractions
from hkdfguard.abstractions import (
    AeadAlgorithm,
    ArrayUtility,
    CryptoProvider,
    EncryptedFormatProvider,
    EncryptionLimitReachedError,
    KeyNotFoundError,
    KeyVersions,
    ObjectClosedError,
    ProtectedCacheBase,
    Utf8,
    VersionedKey,
    WritableBuffer,
)
from hkdfguard.diagnostics import AttributeNames, HkdfGuardLog, HkdfGuardTelemetry, SpanNames, record_exception

_ALGORITHM_NAMES: Final = {AeadAlgorithm.AES_256_GCM: "Aes256Gcm", AeadAlgorithm.CHACHA20_POLY1305: "ChaCha20Poly1305"}
"""The ``hkdfguard.algorithm`` attribute's values: .NET's AeadAlgorithm names, as every port writes them."""


class DataEncryptionKey(abstractions.DataEncryptionKey):
    """A :class:`~hkdfguard.abstractions.DataEncryptionKey` backed by a :class:`CryptoProvider`, which
    holds the key material and performs the AEAD in the value form. This sizes the value buffer via
    the provider, trims the result to exactly what was written, and records telemetry. Owns its
    provider: close closes it.

    It sets no limits of its own. A provider refuses to encrypt once its key has reached its
    encryption budget or, for a key file or native ephemeral key, the native policy's
    ``encrypt_max_age_seconds``: encrypt then raises :class:`EncryptionLimitReachedError`, and
    decrypt keeps working. A ring holding this key as an ephemeral version is told, so it can rotate
    early (see :class:`KeyRing`); the call still raises."""

    def __init__(self, provider: CryptoProvider) -> None:
        """:param provider: holds the key material and performs the AEAD; owned by this key from
            here on, and closed by :meth:`close`"""
        if provider is None:
            raise TypeError("provider must not be None.")
        self._provider = provider
        self._algorithm = provider.algorithm
        self._algorithm_name = _ALGORITHM_NAMES.get(self._algorithm, str(self._algorithm))
        self._encryption_limit_reached: Callable[[EncryptionLimitReachedError], object] | None = None
        """Told when encrypt fails with EncryptionLimitReachedError. Set by the key ring on its
        ephemeral keys only, so key files never rotate early. Run quietly: whatever it raises, the
        caller sees the original exception."""
        self._closed = False
        self._lock = threading.Lock()

    @property
    def algorithm(self) -> AeadAlgorithm:
        return self._algorithm

    def encrypt(self, plaintext: WritableBuffer, *, aad: Buffer = b"") -> bytes:
        """Encrypts ``plaintext`` (zeroed before this returns or raises), bound to ``aad``.

        :returns: the value, sized exactly
        :raises EncryptionLimitReachedError: the key can no longer encrypt; it must be rotated, and
            decryption still works
        """
        try:
            buffer = bytearray(self._provider.get_value_buffer_length(len(memoryview(plaintext))))
        except BaseException:
            ArrayUtility.zero_memory(plaintext)
            raise
        written = self.encrypt_into(plaintext, buffer, aad=aad)
        # A provider that needs working room past the value (the native NUL) over-allocates by it.
        return bytes(buffer) if written == len(buffer) else bytes(memoryview(buffer)[:written])

    def encrypt_into(self, plaintext: WritableBuffer, value: WritableBuffer, *, aad: Buffer = b"") -> int:
        """:raises EncryptionLimitReachedError: the key can no longer encrypt"""
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        try:
            with telemetry.start_span(SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT) as span:
                span.set_attribute(AttributeNames.ALGORITHM, self._algorithm_name)
                if telemetry.sensitive_logging_enabled:
                    telemetry.log_sensitive_operation(span, SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT,
                                                      {AttributeNames.PLAINTEXT_LENGTH: len(memoryview(plaintext)),
                                                       AttributeNames.AAD_LENGTH: len(memoryview(aad))})
                return self._provider.encrypt(plaintext, aad, value)
        except BaseException as error:
            # The provider zeroes plaintext on every path it reaches; this covers a telemetry
            # listener that raised before it was called.
            ArrayUtility.zero_memory(plaintext)
            if isinstance(error, EncryptionLimitReachedError) and self._encryption_limit_reached is not None:
                _quietly(self._encryption_limit_reached, error)
            raise

    def get_value_buffer_length(self, plaintext_length: int) -> int:
        return self._provider.get_value_buffer_length(plaintext_length)

    def decrypt(self, value: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        """Decrypts ``value`` encrypted with the same ``aad`` into ``result``. Never limited."""
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT) as span:
            span.set_attribute(AttributeNames.ALGORITHM, self._algorithm_name)
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT,
                                                  {AttributeNames.VALUE_LENGTH: len(memoryview(value)),
                                                   AttributeNames.AAD_LENGTH: len(memoryview(aad))})
            return self._provider.decrypt(value, aad, result)

    def close(self) -> None:
        """Closes the provider. Safe to call more than once."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._provider.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()


def _quietly(action: Callable[..., object], *args: object) -> None:
    """Runs code the application supplies (its logger, its tracer) so that an exception from it can
    never decide whether a key stays in use, or stop rotation. That includes ``SystemExit``, which a
    handler may raise and which would otherwise end the rotation thread without a word; only
    ``KeyboardInterrupt`` passes."""
    try:
        action(*args)
    except KeyboardInterrupt:
        raise
    except BaseException:  # noqa: S110 - see the docstring
        pass


def _close_quietly(key: abstractions.DataEncryptionKey | None) -> None:
    close = getattr(key, "close", None)
    if callable(close):
        # Releasing one key must not stop the others.
        with contextlib.suppress(Exception):
            close()


class _DataProtector(abstractions.DataProtector):
    """The default :class:`~hkdfguard.abstractions.DataProtector`, created only by
    :meth:`KeyRing.create_protector`. Its name, UTF-8-encoded once, is the AAD for every value, so a
    value protected under one name fails under another. Encrypt uses the ring's current key on every
    call; decrypt uses whichever version the value names."""

    def __init__(self, name: str, key_ring: KeyRing, format_provider: EncryptedFormatProvider) -> None:
        self._name = name
        self._key_ring = key_ring
        self._format_provider = format_provider
        self._aad = bytes(Utf8.encode(name))

    def encrypt(self, plaintext: str) -> str:
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.PROTECTOR_ENCRYPT) as span:
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                                                  {AttributeNames.NAME: self._name, AttributeNames.PLAINTEXT_LENGTH: len(plaintext)})

            version, key = self._key_ring.get_current()
            plaintext_bytes = Utf8.encode(plaintext)
            try:
                encrypted = key.encrypt(plaintext_bytes, aad=self._aad)
            finally:
                ArrayUtility.zero_memory(plaintext_bytes)
            return self._format_provider.format(version, encrypted)

    def decrypt(self, encrypted: str, result: WritableBuffer) -> int:
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.PROTECTOR_DECRYPT) as span:
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.DataProtection.PROTECTOR_DECRYPT,
                                                  {AttributeNames.NAME: self._name, AttributeNames.ENCRYPTED_LENGTH: len(encrypted)})

            value = self._format_provider.parse(encrypted)
            return self._key_ring.get(value.key_version).decrypt(value.value, result, aad=self._aad)

    def get_max_decrypted_length(self, encrypted: str) -> int:
        return self._format_provider.get_max_decrypted_length(encrypted)


class KeyRing(abstractions.KeyRing):
    """Tracks data encryption keys by version. Reads never block; adds are serialized - they only
    happen at startup and rotation. Whichever version is highest is current, the moment it is added.

    The ring owns every key added to it: close closes each one that has a ``close`` method (e.g.
    :class:`DataEncryptionKey`, which closes its provider, zeroing a managed key).

    A ring built with ephemeral keys also rotates on a schedule (see
    :meth:`KeyRingBuilder.with_ephemeral_key_rotation`): every interval it adds a fresh ephemeral key
    at the current version + 1 (the builder refuses a key file above every ephemeral version, which
    the first rotation would supersede). A superseded ephemeral key stays registered for
    :attr:`ephemeral_key_retention`, then the next rotation closes and removes it. Keys read from key
    files are never retired. close stops the rotation before closing any key.

    A ring with ephemeral keys also rotates early: when an encrypt under its current version fails
    because that ephemeral key can no longer encrypt (:class:`EncryptionLimitReachedError` - its
    budget, or the native policy's ``encrypt_max_age_seconds``), the ring starts one rotation on a
    worker thread, exactly as the timer would. The failing call still raises; reports are merged, and
    early rotations start at most once per :attr:`EARLY_ROTATION_MINIMUM_GAP`. This happens with
    scheduled rotation turned off too, and the timer's cadence is not reset. Key files never rotate
    early. A new key has the algorithm of the version it replaces.

    A ring belongs to the process that built it. In a child made by ``os.fork`` - a preloading
    ``gunicorn``, ``multiprocessing``'s ``fork`` start method - :meth:`get_current`, and so every
    encryption, raises ``RuntimeError``; decryption still works. Build the ring after forking.
    """

    EARLY_ROTATION_MINIMUM_GAP: Final = timedelta(minutes=1)
    """The shortest time between the starts of two early rotations: a burst of refused encrypts starts
    one rotation, and a key that keeps failing doesn't load the KEK."""

    SCHEDULE_TRIGGER: Final = "schedule"
    LIMIT_TRIGGER: Final = "limit"

    def __init__(self, format_provider: EncryptedFormatProvider) -> None:
        if format_provider is None:
            raise TypeError("format_provider must not be None.")
        self._format_provider = format_provider
        self._pid = os.getpid()
        self._keys: dict[int, abstractions.DataEncryptionKey] = {}
        self._current: int | None = None
        self._lock = threading.Lock()
        self._closed = False
        # Called when an added version becomes current (add_rotation_callback), held weakly.
        self._rotation_callbacks: list[weakref.ref[Callable[[int], None]]] = []
        self._rotation_callback_lock = threading.Lock()
        # Rotation and retention, touched only by the one rotation thread (or a test driving one rotation).
        self._stop = threading.Event()
        self._rotation_thread: threading.Thread | None = None
        self.ephemeral_key_rotation_interval: timedelta | None = None
        """How often a fresh ephemeral key is added; ``None`` when this ring doesn't rotate."""
        self.ephemeral_key_retention: timedelta | None = None
        """How long a superseded ephemeral key is kept; ``None`` when this ring doesn't rotate."""
        self._ephemeral_versions: set[int] = set()
        self._superseded_at: dict[int, int] = {}  # version -> time.monotonic_ns() first seen superseded
        # Ephemeral key creation, shared by the timer and early rotation; None on a ring without
        # ephemeral keys, which therefore never rotates.
        self._create_ephemeral_key: Callable[[AeadAlgorithm], abstractions.DataEncryptionKey] | None = None
        self._rotation_logger: logging.Logger | None = None
        # One rotation at a time, whatever started it: the retention state above is the rotation's alone.
        self._rotation_gate = threading.Lock()
        # Early rotation: at most one in flight, at most one start per gap, none once close has begun.
        self._early_lock = threading.Lock()
        self._early_thread: threading.Thread | None = None
        self._last_early_start: float | None = None
        self._early_rotation_minimum_gap = self.EARLY_ROTATION_MINIMUM_GAP.total_seconds()  # tests shorten it

    # --- Keys -----------------------------------------------------------------------------------

    @property
    def current_version(self) -> int:
        current = self._current
        if current is None:
            raise RuntimeError("No current version has been set. Add a key first.")
        return current

    def add(self, version: int, key: abstractions.DataEncryptionKey) -> None:
        """Registers ``key`` for ``version``; a version higher than every other becomes current. On
        success the ring owns the key; if add raises, ownership stays with the caller.

        :raises ValueError: ``version`` is outside the signed 32-bit range, or a key is already
            registered for it
        :raises ObjectClosedError: the ring has been closed
        """
        if key is None:
            raise TypeError("key must not be None.")
        KeyVersions.require_valid(version)
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.start_span(SpanNames.DataProtection.KEY_RING_ADD) as span:
            with self._lock:
                if self._closed:
                    raise ObjectClosedError("This key ring has been closed.")
                if version in self._keys:
                    raise ValueError(f"A key for version {version} is already registered.")
                self._keys[version] = key
                previous = self._current
                became_current = previous is None or version > previous
                if became_current:
                    self._current = version
                if telemetry.sensitive_logging_enabled:
                    telemetry.log_sensitive_operation(span, SpanNames.DataProtection.KEY_RING_ADD,
                                                      {AttributeNames.KEY_VERSION: version, AttributeNames.KEY_RING_BECAME_CURRENT: became_current})
            # Outside the lock, so a callback can use the ring. A rotation retires keys only after its
            # add returns, so every callback has finished while the superseded key still decrypts.
            if became_current and previous is not None:
                self._notify_rotated(version)

    def add_rotation_callback(self, on_rotated: Callable[[int], None]) -> None:
        """See :meth:`hkdfguard.abstractions.KeyRing.add_rotation_callback`: held weakly, run on the
        thread that adds the version, before that rotation retires anything, with any exception
        from it ignored.

        :raises TypeError: ``on_rotated`` is ``None`` or isn't callable
        """
        if on_rotated is None or not callable(on_rotated):
            raise TypeError("on_rotated must be callable.")
        with self._rotation_callback_lock:
            self._rotation_callbacks.append(weakref.ref(on_rotated))

    def _notify_rotated(self, version: int) -> None:
        # Runs every live callback, quietly, dropping those whose owner has been collected.
        with self._rotation_callback_lock:
            live = [callback for reference in self._rotation_callbacks if (callback := reference()) is not None]
            self._rotation_callbacks = [reference for reference in self._rotation_callbacks if reference() is not None]
        for callback in live:
            _quietly(callback, version)

    def get(self, version: int) -> abstractions.DataEncryptionKey:
        """:raises KeyNotFoundError: never added, or a superseded ephemeral key since retired"""
        key = self._keys.get(version)
        if key is not None:
            return key
        with HkdfGuardTelemetry.DATA_PROTECTION.start_span(SpanNames.DataProtection.KEY_RING_GET):
            raise KeyNotFoundError(f"No key is registered for version {version}.")

    def find(self, version: int) -> abstractions.DataEncryptionKey | None:
        return self._keys.get(version)

    def get_current(self) -> VersionedKey:
        """:raises RuntimeError: no key has been added, or this process was forked from the one that
            built the ring: the rotation thread didn't survive the fork, and each process would count
            its keys' encryptions separately
        """
        # Before the lock, which another thread may have held at the fork: the child would wait on it for ever.
        pid = os.getpid()
        if pid != self._pid:
            with HkdfGuardTelemetry.DATA_PROTECTION.start_span(SpanNames.DataProtection.KEY_RING_GET_CURRENT):
                raise RuntimeError(f"This key ring was built in process {self._pid}, and this is {pid}, a fork of it: its ephemeral key rotation "
                                   "stopped at the fork, and each process would count its keys' encryptions separately. Build the ring after "
                                   "forking (in each worker); decryption still works.")
        with self._lock:
            current = self._current
            key = self._keys.get(current) if current is not None else None
        if current is None or key is None:
            with HkdfGuardTelemetry.DATA_PROTECTION.start_span(SpanNames.DataProtection.KEY_RING_GET_CURRENT):
                raise RuntimeError("No current version has been set. Add a key first.")
        return VersionedKey(current, key)

    def create_protector(self, name: str) -> abstractions.DataProtector:
        """A protector bound to this ring, whose name is the AAD of every value it protects.
        ``ProtectedConfigurationPurpose.for_key(key)`` names the protector a configuration reader uses.

        :raises TypeError: ``name`` is ``None``
        :raises ValueError: ``name`` is empty, starts with the protected cache's reserved AAD prefix,
            or is not valid UTF-16
        """
        if name is None:
            raise TypeError("name must not be None.")
        if not name:
            raise ValueError("A protector name must not be empty.")
        if name.startswith(ProtectedCacheBase.AAD_PREFIX):
            raise ValueError(f"Protector names starting with '{ProtectedCacheBase.AAD_PREFIX}' are reserved for ProtectedCache's entries.")
        return _DataProtector(name, self, self._format_provider)

    # --- Ephemeral key rotation -----------------------------------------------------------------

    def _configure_ephemeral_key_retention(self, retention: timedelta, versions: Collection[int]) -> None:
        """Enables retirement: ``versions`` are eligible for it (as is every version a rotation adds),
        and ``retention`` is how long a superseded one is kept. Called once, by the builder."""
        self.ephemeral_key_retention = retention
        self._ephemeral_versions.update(versions)

    def _configure_ephemeral_key_creation(self, create_key: Callable[[AeadAlgorithm], abstractions.DataEncryptionKey],
                                          logger: logging.Logger | None) -> None:
        """Enables rotation, scheduled or early: ``create_key`` makes each new ephemeral key, given the
        algorithm of the version it replaces. Called once, by the builder, before any key is tracked."""
        self._create_ephemeral_key = create_key
        self._rotation_logger = logger

    def _track_ephemeral_key(self, version: int, key: abstractions.DataEncryptionKey) -> None:
        """Marks ``key``, registered at ``version``, as ephemeral: if an encrypt under it is refused
        while it is current, the ring rotates early. A key that isn't a :class:`DataEncryptionKey`
        can't report, and is left alone."""
        if isinstance(key, DataEncryptionKey):
            key._encryption_limit_reached = lambda reason: self._report_encryption_limit_reached(version, reason)

    def _start_ephemeral_key_rotation(self, interval: timedelta, create_key: Callable[[], abstractions.DataEncryptionKey] | None = None,
                                      logger: logging.Logger | None = None) -> None:
        """Starts the scheduled rotation, every ``interval``. Called once, by the builder, after
        :meth:`_configure_ephemeral_key_creation`; a test may pass a ``create_key`` that ignores the
        algorithm instead."""
        if create_key is not None:
            make = create_key
            self._configure_ephemeral_key_creation(lambda _algorithm: make(), logger)
        if self._create_ephemeral_key is None:
            raise RuntimeError("Ephemeral key creation must be configured before rotation starts.")
        self.ephemeral_key_rotation_interval = interval
        self._rotation_thread = threading.Thread(target=self._run_rotation, args=(interval.total_seconds(), self._create_ephemeral_key,
                                                                                  self._rotation_logger),
                                                 name="hkdfguard-key-ring-rotation", daemon=True)
        self._rotation_thread.start()

    def _run_rotation(self, interval: float, create_key: Callable[..., abstractions.DataEncryptionKey], logger: logging.Logger | None) -> None:
        next_tick = time.monotonic() + interval
        try:
            while not self._stop.wait(max(0.0, next_tick - time.monotonic())):
                next_tick = max(next_tick + interval, time.monotonic())
                try:
                    self._rotate(create_key, logger, self.SCHEDULE_TRIGGER, None, self._stop.is_set)
                except Exception as error:
                    if self._stop.is_set():
                        return
                    # Only the application's tracer can get here (every other failure is handled inside
                    # the rotation). Keep rotating: a thread that ends here would leave the current key
                    # in use indefinitely with nothing to say so.
                    _quietly(HkdfGuardLog.ephemeral_key_rotation_failed, logger, self.current_version, error)
        except BaseException as error:
            # Something the per-rotation guard can't hold (SystemExit, MemoryError) ended the loop:
            # say so, since nothing else will.
            if not self._stop.is_set():
                _quietly(HkdfGuardLog.background_task_terminated, logger, "ephemeral key rotation",
                         "The current ephemeral key stays in use and superseded keys are no longer retired.", error)
            raise

    def _report_encryption_limit_reached(self, version: int, reason: EncryptionLimitReachedError) -> None:
        """The current ephemeral key at ``version`` refused an encrypt. Starts one early rotation on a
        worker thread, unless one is running, one started less than the minimum gap ago, the version
        is no longer current, or the ring is closing. Never blocks the caller and never raises."""
        create_key = self._create_ephemeral_key
        if create_key is None or self._current != version:
            return
        with self._early_lock:
            if self._stop.is_set() or (self._early_thread is not None and self._early_thread.is_alive()):
                return
            now = time.monotonic()
            if self._last_early_start is not None and now - self._last_early_start < self._early_rotation_minimum_gap:
                return
            self._last_early_start = now
            self._early_thread = threading.Thread(target=self._run_early_rotation, args=(create_key, version, reason),
                                                  name="hkdfguard-key-ring-early-rotation", daemon=True)
            self._early_thread.start()

    def _run_early_rotation(self, create_key: Callable[[AeadAlgorithm], abstractions.DataEncryptionKey], version: int,
                            reason: EncryptionLimitReachedError) -> None:
        # close stopped it, or it failed and was logged already: nothing waits on this thread.
        with contextlib.suppress(Exception):
            self._rotate(create_key, self._rotation_logger, self.LIMIT_TRIGGER, (version, reason), self._stop.is_set)

    def _rotate_ephemeral_key(self, create_key: Callable[[], abstractions.DataEncryptionKey], logger: logging.Logger | None,
                              stopping: Callable[[], bool]) -> bool:
        """One scheduled rotation, with a creator that ignores the algorithm (tests drive rotation
        through this)."""
        return self._rotate(lambda _algorithm: create_key(), logger, self.SCHEDULE_TRIGGER, None, stopping)

    def _rotate(self, create_key: Callable[[AeadAlgorithm], abstractions.DataEncryptionKey], logger: logging.Logger | None, trigger: str,
                early: tuple[int, EncryptionLimitReachedError] | None, stopping: Callable[[], bool]) -> bool:
        """Rotations run one at a time. An early one does nothing once its version is no longer
        current: a rotation that finished while it waited has already replaced it."""
        with self._rotation_gate:
            if early is not None and early[0] != self._current:
                return False
            return self._rotate_under_gate(create_key, logger, trigger, early, stopping)

    def _rotate_under_gate(self, create_key: Callable[[AeadAlgorithm], abstractions.DataEncryptionKey], logger: logging.Logger | None,
                           trigger: str, early: tuple[int, EncryptionLimitReachedError] | None, stopping: Callable[[], bool]) -> bool:
        """One rotation: create a key, with the algorithm of the current version, add it at the
        current version + 1, then retire every ephemeral key whose retention has run out. A failure is
        recorded and logged and the current key stays in use; during shutdown it is re-raised
        instead. A key created but not added is always closed.

        :returns: True if a new key became current
        """
        telemetry = HkdfGuardTelemetry.DATA_PROTECTION
        with telemetry.tracer.start_as_current_span(SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL, record_exception=False,
                                                    set_status_on_exception=False) as span:
            _quietly(span.set_attribute, AttributeNames.TRIGGER, trigger)
            current = self.current_version
            if early is not None:
                _quietly(HkdfGuardLog.ephemeral_key_rotation_started, logger, current, str(early[1]))
            if current == KeyVersions.MAX_VALUE:
                exhausted = RuntimeError(f"Version {current} is current, so there is no higher version to rotate to; the current key stays in use.")
                _quietly(span.record_exception, exhausted)
                _quietly(HkdfGuardLog.ephemeral_key_rotation_failed, logger, current, exhausted)
                return False

            # The algorithm belongs to the key: a rotation keeps the one its version had.
            current_key = self.find(current)
            algorithm = current_key.algorithm if current_key is not None else AeadAlgorithm.AES_256_GCM
            key: abstractions.DataEncryptionKey | None = None
            try:
                key = create_key(algorithm)
                self.add(current + 1, key)
            except Exception as error:
                # Not added, so not owned by the ring: release its revealed key here.
                _close_quietly(key)
                if stopping():
                    raise
                _quietly(record_exception, span, error)
                _quietly(HkdfGuardLog.ephemeral_key_rotation_failed, logger, current, error)
                return False

            # Added: the ring owns the key and it is current, so nothing from here on may close it.
            self._ephemeral_versions.add(current + 1)
            self._track_ephemeral_key(current + 1, key)
            _quietly(span.set_attribute, AttributeNames.KEY_VERSION, current + 1)
            _quietly(HkdfGuardLog.ephemeral_key_rotated, logger, current + 1)

        self._retire_superseded_ephemeral_keys(time.monotonic_ns(), logger, stopping)
        return True

    def _retire_superseded_ephemeral_keys(self, now_ns: int, logger: logging.Logger | None, stopping: Callable[[], bool]) -> None:
        """Retires every ephemeral key superseded at least the retention ago: removes it, so get/find
        no longer find it, and closes it. An ephemeral key is first seen as superseded by the rotation
        after the one replacing it, so it is kept at least the retention. Key-file versions are never touched."""
        retention = self.ephemeral_key_retention
        if retention is None:
            return

        current = self.current_version
        for version in self._ephemeral_versions:
            if version != current:
                self._superseded_at.setdefault(version, now_ns)

        retention_ns = int(retention.total_seconds() * 1_000_000_000)
        for version, superseded_at in list(self._superseded_at.items()):
            if version == current or now_ns - superseded_at < retention_ns:
                continue
            del self._superseded_at[version]
            self._ephemeral_versions.discard(version)
            with self._lock:
                key = self._keys.pop(version, None)
            if key is None:
                continue
            try:
                close = getattr(key, "close", None)
                if callable(close):
                    close()
            except Exception as error:
                if not stopping():
                    _quietly(HkdfGuardLog.ephemeral_key_retirement_failed, logger, version, error)
            else:
                _quietly(HkdfGuardLog.ephemeral_key_retired, logger, version)

    # --- Lifetime -------------------------------------------------------------------------------

    def close(self) -> None:
        """Stops rotation, scheduled and early, then closes every key that has a ``close`` method. Safe
        to call more than once. A rotation still waiting on its KEK is not waited for: when it
        finishes it finds the ring closed and closes its own key."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            with self._early_lock:
                self._stop.set()
            keys = list(self._keys.values())
        for key in keys:
            _close_quietly(key)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()

