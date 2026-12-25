"""Shared plumbing for every protected cache."""

from __future__ import annotations

import threading
from collections.abc import Buffer, Iterator
from contextlib import contextmanager
from typing import ClassVar

from hkdfguard.abstractions._aead_value import AeadValue
from hkdfguard.abstractions._buffers import ArrayUtility, Utf8, WritableBuffer
from hkdfguard.abstractions._interfaces import KeyRing, KeyTrackingValue, ProtectedReadOnlyCache
from hkdfguard.abstractions._rules import ascii_upper
from hkdfguard.diagnostics import AttributeNames, CacheMetrics, HkdfGuardTelemetry, SpanNames, quotes_names


class _CountedDecrypt:
    # How many bytes the decrypt being counted wrote; 0 for a missing name.
    __slots__ = ("written",)

    def __init__(self) -> None:
        self.written = 0


class ProtectedCacheBase(ProtectedReadOnlyCache):
    """Shared :class:`ProtectedReadOnlyCache` plumbing: a :class:`KeyRing` to encrypt and decrypt
    through, a thread-safe map of encrypted entries keyed by name, and the encrypt/decrypt/telemetry
    logic every concrete cache needs. decrypt and find_max_decrypted_length fall back to
    :meth:`_try_populate` on a miss - by default nothing, but a subclass backed by an external source
    overrides it to fetch a value and encrypt it in on demand. decrypt_async and
    find_max_decrypted_length_async fall back to :meth:`_try_populate_async` instead, which calls
    _try_populate unless it is overridden too.

    **Keys come from the ring, so the cache follows rotation.** Every value is encrypted under the
    ring's current key when stored, and its entry records that version; decrypt uses exactly that
    version. The cache never owns or closes keys.

    **An entry under a retired key.** Once the ring retires a version (a superseded ephemeral key
    whose retention has run out), an entry encrypted under it can never be decrypted again. A lookup
    that finds one calls :meth:`_try_evict_retired`. A cache that can get the value again - one that
    fetches or derives it in :meth:`_try_populate` - overrides that to drop the entry, and the lookup
    carries on as for a name not stored. By default the entry is kept and the lookup raises
    :class:`KeyNotFoundError`. A cache with nowhere to get a value again can instead re-encrypt what
    it holds when the ring rotates (:meth:`_re_encrypt_under_current_key`, from
    :meth:`KeyRing.add_rotation_callback`), before the old key retires.

    **Every entry is bound to its name.** Each value is encrypted with AAD derived from its name
    (see :meth:`aad_for`) and decrypted with the AAD of the name it is looked up by, so a ciphertext
    that ends up under any other name fails authentication.

    Names match ignoring ASCII case only (see :meth:`_canonical_name`), and the AAD follows the
    same rule, so every spelling that reaches an entry also authenticates against it.

    **Telemetry.** Every decrypt is a span and counts once toward :meth:`CacheMetrics.operations
    <hkdfguard.diagnostics.CacheMetrics.operations>`, as ``success``, ``not_found`` or ``error``.
    """

    AAD_PREFIX = "HkdfGuard.Cache:"
    """The prefix of every cache entry's AAD, keeping it distinct from any other purpose."""

    _counts_decrypts: ClassVar[bool] = True
    """Whether decrypts count toward :meth:`CacheMetrics.operations
    <hkdfguard.diagnostics.CacheMetrics.operations>`. ``False`` in a private store whose lookups aren't
    a cache's own, and would be counted besides those of the cache that owns it."""

    def __init__(self, key_ring: KeyRing) -> None:
        if key_ring is None:
            raise TypeError("key_ring must not be None.")
        self._key_ring = key_ring
        # Keyed by _canonical_name, so lookups match exactly the names whose AAD they produce.
        self._data: dict[str, KeyTrackingValue] = {}
        self._lock = threading.Lock()

    @staticmethod
    def aad_for(name: str) -> bytes:
        """The AAD a value stored under ``name`` is bound to: the UTF-8 bytes of :attr:`AAD_PREFIX`
        followed by ``name``, with ASCII a-z upper-cased.

        :raises TypeError: ``name`` is ``None``
        :raises ValueError: ``name`` is not valid UTF-16 (an unpaired surrogate)
        """
        if name is None:
            raise TypeError("name must not be None.")
        return bytes(Utf8.encode_strict(ProtectedCacheBase.AAD_PREFIX + ascii_upper(name)))

    @staticmethod
    def _canonical_name(name: str) -> str:
        """How names are matched: two names are one entry exactly when their canonical names are
        equal - ASCII a-z upper-cased, every other character compared as-is."""
        if name is None:
            raise TypeError("name must not be None.")
        return ascii_upper(name)

    def _try_populate(self, name: str) -> bool:
        """Called when ``name`` isn't stored, before decrypt/find_max_decrypted_length give up.
        Override to pull a value in from an external source and store it (via :meth:`_encrypt` and
        :meth:`_put_entry` for this same name) before returning ``True``."""
        return False

    async def _try_populate_async(self, name: str) -> bool:
        """:meth:`_try_populate` for decrypt_async/find_max_decrypted_length_async: override it too,
        to do the same without blocking the event loop. The default calls _try_populate. Cancelling
        the lookup cancels this coroutine.

        :returns: ``True`` if ``name`` was populated as a result of this call
        """
        return self._try_populate(name)

    def _put_entry(self, name: str, entry: KeyTrackingValue) -> None:
        """Stores an entry from :meth:`_encrypt`/:meth:`_encrypt_text` for this same name, replacing any."""
        with self._lock:
            self._data[self._canonical_name(name)] = entry

    def _put_entry_if_absent(self, name: str, entry: KeyTrackingValue) -> bool:
        """Stores an entry unless one is already stored under ``name``; ``True`` if it was stored."""
        key = self._canonical_name(name)
        with self._lock:
            if key in self._data:
                return False
            self._data[key] = entry
            return True

    def _get_entry(self, name: str) -> KeyTrackingValue | None:
        """The entry stored under ``name``, without falling back to :meth:`_try_populate`."""
        with self._lock:
            return self._data.get(self._canonical_name(name))

    def _remove_entry(self, name: str) -> bool:
        with self._lock:
            return self._data.pop(self._canonical_name(name), None) is not None

    def _remove_entry_if(self, name: str, entry: KeyTrackingValue) -> bool:
        """Removes ``name``'s entry only if it is still ``entry`` (the same object), so a replacement
        stored meanwhile is kept; ``True`` if it was removed."""
        key = self._canonical_name(name)
        with self._lock:
            if self._data.get(key) is not entry:
                return False
            del self._data[key]
            return True

    def _entries(self) -> list[tuple[str, KeyTrackingValue]]:
        """A snapshot of every entry, by canonical name."""
        with self._lock:
            return list(self._data.items())

    def _is_key_version_registered(self, version: int) -> bool:
        """Whether the ring still holds ``version``."""
        return self._key_ring.find(version) is not None

    def _try_evict_retired(self, name: str, entry: KeyTrackingValue) -> bool:
        """Called when a lookup finds ``name``'s entry encrypted under a key version the ring no
        longer holds, so it can never be decrypted again. Override to remove that entry and return
        ``True``: the lookup then carries on as for a name not stored, through
        :meth:`_try_populate` or :meth:`_try_populate_async`. Remove it only if it is still that
        entry (:meth:`_remove_entry_if`), so a replacement stored meanwhile is kept. The default
        keeps it and returns ``False``, and the lookup raises :class:`KeyNotFoundError`: right for a
        cache that has nowhere to get the value again."""
        return False

    def _re_encrypt_under_current_key(self) -> list[Exception]:
        """Re-encrypts, under the ring's current key, every entry whose version is older than the
        current one but still registered, so it outlives that version's retirement. Call it when the
        ring rotates (see :meth:`KeyRing.add_rotation_callback`). Each entry is replaced only if it is
        still the one read, so a value stored meanwhile is kept. An entry that fails is left as it was
        and its exception returned; the rest are still re-encrypted. Each plaintext is held in a
        ``bytearray`` zeroed afterwards, as in decrypt.

        :returns: the failures, one per entry, each noting the entry's name for logged_error to
            remove; empty when every entry was re-encrypted
        """
        try:
            current = self._key_ring.current_version
        except RuntimeError:
            return []

        failures: list[Exception] = []
        for key, entry in self._entries():
            if entry.key_version == current or not self._is_key_version_registered(entry.key_version):
                continue
            try:
                replacement = self._re_encrypt(key, entry)
            except Exception as failure:
                failures.append(quotes_names(failure, key))
                continue
            with self._lock:
                if self._data.get(key) is entry:
                    self._data[key] = replacement
        return failures

    def _re_encrypt(self, name: str, entry: KeyTrackingValue) -> KeyTrackingValue:
        plaintext = bytearray(AeadValue.get_max_plaintext_length(len(entry.value)))
        try:
            written = self._decrypt_entry(name, entry, plaintext)
            return self._encrypt(name, memoryview(plaintext)[:written])
        finally:
            ArrayUtility.zero_memory(plaintext)

    def _live(self, name: str, entry: KeyTrackingValue) -> KeyTrackingValue | None:
        """``entry``, or the live replacement a concurrent lookup stored for it; ``None`` when it was
        under a retired key and the cache dropped it, so the lookup goes on as a miss. An entry kept
        under a retired version fails in :meth:`_decrypt_entry` with KeyNotFoundError."""
        if self._is_key_version_registered(entry.key_version) or not self._try_evict_retired(name, entry):
            return entry
        replacement = self._get_entry(name)
        if replacement is not None and self._is_key_version_registered(replacement.key_version):
            return replacement
        return None

    def _find_entry(self, name: str) -> KeyTrackingValue | None:
        entry = self._get_entry(name)
        if entry is not None and (entry := self._live(name, entry)) is not None:
            return entry
        return self._get_entry(name) if self._try_populate(name) else None

    async def _find_entry_async(self, name: str) -> KeyTrackingValue | None:
        # _find_entry through _try_populate_async; cancelling the lookup cancels the population.
        entry = self._get_entry(name)
        if entry is not None and (entry := self._live(name, entry)) is not None:
            return entry
        return self._get_entry(name) if await self._try_populate_async(name) else None

    def decrypt(self, name: str, result: WritableBuffer) -> int:
        """:raises KeyNotFoundError: the entry's key version is no longer in the ring"""
        with self._decrypt_span(name), self._counted_decrypt() as counted:
            entry = self._find_entry(name)
            counted.written = 0 if entry is None else self._decrypt_found(name, entry, result)
            return counted.written

    def find_max_decrypted_length(self, name: str) -> int | None:
        entry = self._find_entry(name)
        return None if entry is None else AeadValue.get_max_plaintext_length(len(entry.value))

    async def decrypt_async(self, name: str, result: WritableBuffer) -> int:
        """:raises KeyNotFoundError: the entry's key version is no longer in the ring"""
        # The span is current across the await: OpenTelemetry's context lives in contextvars, which
        # follow the task.
        with self._decrypt_span(name), self._counted_decrypt() as counted:
            entry = await self._find_entry_async(name)
            counted.written = 0 if entry is None else self._decrypt_found(name, entry, result)
            return counted.written

    async def find_max_decrypted_length_async(self, name: str) -> int | None:
        entry = await self._find_entry_async(name)
        return None if entry is None else AeadValue.get_max_plaintext_length(len(entry.value))

    def _names_in(self, name: str) -> list[str]:
        """Every name a failure looking ``name`` up could quote, removed from what its span shows unless
        sensitive logging is on (:meth:`ComponentTelemetry.logged_error
        <hkdfguard.diagnostics.ComponentTelemetry.logged_error>`). Override when ``name`` is derived
        from others."""
        return [name]

    @contextmanager
    def _decrypt_span(self, name: str) -> Iterator[None]:
        telemetry = HkdfGuardTelemetry.ROOT
        with telemetry.start_span(SpanNames.Cache.DECRYPT, lambda: self._names_in(name)) as span:
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.Cache.DECRYPT, {AttributeNames.NAME: str(name)})
            yield

    @contextmanager
    def _counted_decrypt(self) -> Iterator[_CountedDecrypt]:
        # Counts one decrypt, whatever its outcome.
        counted = _CountedDecrypt()
        try:
            yield counted
        except BaseException:
            self._record_decrypt("error")
            raise
        self._record_decrypt("success" if counted.written else "not_found")

    def _record_decrypt(self, result: str) -> None:
        """Counts one decrypt in :meth:`CacheMetrics.operations
        <hkdfguard.diagnostics.CacheMetrics.operations>`: ``result`` is ``success``, ``not_found`` or
        ``error``. Nothing is counted when :attr:`_counts_decrypts` is ``False``."""
        if self._counts_decrypts:
            CacheMetrics.operations().add(1, {AttributeNames.OPERATION_NAME: SpanNames.Cache.DECRYPT, AttributeNames.RESULT: result})

    def _on_decrypt_failed(self, name: str, exception: Exception) -> None:
        """Called when decrypting an entry that was found fails - it didn't authenticate, or its key
        version is no longer in the ring - before the lookup raises ``exception``. Override to log it,
        through :meth:`ComponentTelemetry.logged_error
        <hkdfguard.diagnostics.ComponentTelemetry.logged_error>`. A failure to fetch a missing name
        isn't reported here: the fetch that failed logs it. The default does nothing."""

    def _decrypt_found(self, name: str, entry: KeyTrackingValue, result: WritableBuffer) -> int:
        try:
            return self._decrypt_entry(name, entry, result)
        except Exception as exception:
            self._on_decrypt_failed(name, exception)
            raise

    def _decrypt_entry(self, name: str, entry: KeyTrackingValue, result: WritableBuffer) -> int:
        return self._key_ring.get(entry.key_version).decrypt(entry.value, result, aad=self.aad_for(name))

    def _encrypt(self, name: str, plaintext: WritableBuffer) -> KeyTrackingValue:
        """Encrypts ``plaintext`` under the ring's current key, bound to ``name`` - store the result
        under that same name. ``plaintext`` is zeroed on every path.

        :raises ValueError: ``plaintext`` is empty (a missing name reads as 0 bytes, so an empty value
            would be indistinguishable from none), or ``name`` is not valid UTF-16
        :raises RuntimeError: the ring has no key yet
        """
        try:
            if len(memoryview(plaintext)) == 0:
                raise ValueError("An empty value cannot be cached: decrypt reports a missing name as 0 bytes.")

            aad = self.aad_for(name)
            # Resolved on every call, so a value stored after a rotation uses the new key.
            version, key = self._key_ring.get_current()
            return KeyTrackingValue(version, key.encrypt(plaintext, aad=aad))
        finally:
            # Normally already done by the key; this covers a failure before encrypting.
            ArrayUtility.zero_memory(plaintext)

    def _encrypt_text(self, name: str, plaintext: str) -> KeyTrackingValue:
        """:meth:`_encrypt` for text, as UTF-8; the ``bytearray`` it is encoded into is zeroed on every
        path. ``plaintext`` and the temporary ``bytes`` made while encoding it are immutable and are not."""
        if not plaintext:
            raise ValueError("An empty value cannot be cached: decrypt reports a missing name as 0 bytes.")
        encoded = Utf8.encode(plaintext)
        try:
            return self._encrypt(name, encoded)
        finally:
            ArrayUtility.zero_memory(encoded)

    def _encrypt_any(self, name: str, plaintext: WritableBuffer | str | Buffer) -> KeyTrackingValue:
        """Encrypts a ``str`` as UTF-8 text, or a writable buffer as bytes (zeroing it)."""
        if isinstance(plaintext, str):
            return self._encrypt_text(name, plaintext)
        if isinstance(plaintext, (bytearray, memoryview)):
            return self._encrypt(name, plaintext)
        raise TypeError("plaintext must be a str or a writable buffer (bytearray or memoryview); bytes can't be zeroed.")
