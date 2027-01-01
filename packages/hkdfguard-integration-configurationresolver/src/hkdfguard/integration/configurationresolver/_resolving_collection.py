"""A cache collection that resolves the templates its sources hold."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from enum import Enum, auto
from typing import Final, Self

from hkdfguard.abstractions import ArrayUtility, KeyRing, KeyTrackingValue, ProtectedCacheBase, ProtectedReadOnlyCache, WritableBuffer
from hkdfguard.diagnostics import AttributeNames, HkdfGuardTelemetry, SpanNames, logged_names, quotes_names
from hkdfguard.integration.configurationresolver._errors import DestinationTooSmallError
from hkdfguard.integration.configurationresolver._protected_cache_value_provider import ProtectedCacheValueProvider
from hkdfguard.integration.configurationresolver._reader import ConfigurationItemReader
from hkdfguard.integration.configurationresolver._resolver import ConfigurationItemResolver
from hkdfguard.integration.configurationresolver._tokens import ConfigurationItemTokenBase, DefaultToken
from hkdfguard.integration.configurationresolver._value_providers import ValueProvider, ValueStatus


class _Location(Enum):
    MISSING = auto()
    """No source holds the name, or its template resolved to nothing."""

    SOURCE = auto()
    """A source holds the name, and its value has no items: that source answers."""

    RESOLVED = auto()
    """The name's template was resolved: look in the resolved store again. If an invalidate or
    clear kept the result out of it, the lookup resolves it again."""


class ResolvingProtectedCacheCollection(ProtectedReadOnlyCache):
    """``ProtectedCacheCollection`` with templates: aggregates :class:`ProtectedReadOnlyCache`
    sources, checked in the order they were added, and resolves a value holding configuration items
    - ``"Host=db;Password=${db-password}"`` - on its first lookup, from every source (then any
    value providers added with :meth:`add_value_provider`). The resolved value is encrypted under
    the ring's current key, bound to its name as every :class:`ProtectedCacheBase` entry is, and
    cached, so later lookups only decrypt it. A value without items is answered by its source,
    unchanged. The port of ResolvingProtectedCacheCollection.

    **Templates are trusted, so only the sources you name hold them.** A template's items may name
    any value in any source, so whoever can write a template can have any secret put into it. Only
    a value from a source added with ``add(source, templates=True)`` is read as a template; a value
    from any other source is answered as it is, ``${...}`` and all, and is never asked which other
    values to reveal. (.NET's ``AddTemplateSource`` and ``Add``.) Keep templates
    where only the application's own configuration is written - a ``FilePerSecretCache`` or
    ``JsonSecretsFileReadOnlyCache`` the deployment wrote - and the secrets they name wherever they
    live. Items are resolved one level deep: an item
    whose value is itself a template inserts that template's text unresolved. A value that is a
    template but names a value no source or provider has raises :class:`ConfigurationKeyError` on
    lookup, rather than reporting the name missing. One that resolves to nothing is reported
    missing, as an empty value can't be cached. In a template source an escaped item always reads
    as literal text - with the default token, ``pa$${ss}word`` reads as ``pa${ss}word`` - whether
    or not the value holds other items; a plain source's value keeps its ``$$``.

    **Resolved values are kept until invalidated.** When a value a template uses changes - a
    ``ProtectedCache.add_or_update``, a rotated remote secret - call :meth:`invalidate` for the
    template's name, or :meth:`clear`; the next lookup resolves it again. A resolution already under
    way when either is called doesn't cache its result. Which source holds a value without items is
    remembered too, and forgotten the same way. Add every source and provider before the first
    lookup. A resolved value is encrypted under the ring's current key; when the ring retires that
    key, the next lookup drops the value and resolves the template again, as after invalidate, so it
    reads the current values of its items. Names match exactly, so ``conn`` and ``CONN`` are kept
    apart, though most sources answer both with one value: at most :attr:`MAX_CACHED_SPELLINGS`
    spellings of a name that differ only in ASCII case are kept, the oldest forgotten first.

    A source that raises fails the lookup, as in ``ProtectedCacheCollection``, and the same advice
    holds: add local sources before remote ones. decrypt_async and find_max_decrypted_length_async
    find the value and every value its template names with each source's async members, then read
    each from the source found holding it, which has it in hand, so no source - one ahead that
    lacks the value included - blocks the event loop; the synchronous members block on a remote fetch.
    """

    DEFAULT_MAX_RESOLVED_LENGTH: Final = 1 << 20
    """The default :attr:`max_resolved_length`: 1 MiB."""

    MAX_CACHED_SPELLINGS: Final = 8
    """How many spellings of one name, differing only in ASCII case, are remembered at once; a new one
    past that makes the oldest be looked up again."""

    def __init__(
        self,
        key_ring: KeyRing,
        *,
        token: ConfigurationItemTokenBase | None = None,
        max_resolved_length: int = DEFAULT_MAX_RESOLVED_LENGTH,
    ) -> None:
        """:param key_ring: encrypts each resolved value under its current key, and decrypts it
            under the version it recorded; owned by the caller
        :param token: the token that marks an item; :class:`DefaultToken` by default
        :param max_resolved_length: the most UTF-8 bytes a resolved value may hold; a template that
            resolves to more raises ``RuntimeError`` on lookup
        :raises TypeError: ``key_ring`` is ``None``
        :raises ValueError: ``max_resolved_length`` is less than 1
        """
        if key_ring is None:
            raise TypeError("key_ring must not be None.")
        if max_resolved_length < 1:
            raise ValueError(f"max_resolved_length must be at least 1, not {max_resolved_length}.")
        self._resolved = _ResolvedStore(key_ring)
        self._token = DefaultToken() if token is None else token
        self._max_resolved_length = max_resolved_length
        self._sources: tuple[ProtectedReadOnlyCache, ...] = ()
        # The sources whose values may be templates: see add.
        self._template_sources: tuple[ProtectedReadOnlyCache, ...] = ()
        self._value_providers: tuple[ValueProvider, ...] = ()
        self._plain: dict[str, ProtectedReadOnlyCache] = {}
        # The names remembered, resolved or plain, by the name in ASCII lower case, oldest first.
        self._spellings: dict[str, list[str]] = {}
        self._gate = threading.Lock()
        self._generation = 0

    @property
    def token(self) -> ConfigurationItemTokenBase:
        """The token that marks an item."""
        return self._token

    @property
    def max_resolved_length(self) -> int:
        """The most UTF-8 bytes a resolved value may hold."""
        return self._max_resolved_length

    def add(self, source: ProtectedReadOnlyCache, *, templates: bool = False) -> Self:
        """Registers ``source`` as an additional lookup source, checked after every source already
        added - for names and for the items in templates alike.

        :param templates: whether ``source``'s values may be templates. Only a value found in such a
            source has its items resolved; a value from any other source is answered as it is,
            ``${...}`` and all. A template can name any value in any source, so say ``True`` only
            for a source whose every value is written by someone trusted with all of them - the
            application's own configuration, say, rather than a store others can write to.
        :returns: this same collection, for fluent chaining
        :raises TypeError: ``source`` is ``None``
        """
        if source is None:
            raise TypeError("source must not be None.")
        with self._gate:
            self._sources = (*self._sources, source)
            if templates:
                self._template_sources = (*self._template_sources, source)
        return self

    def _may_hold_templates(self, source: ProtectedReadOnlyCache) -> bool:
        return any(source is trusted for trusted in self._template_sources)

    def add_value_provider(self, value_provider: ValueProvider) -> Self:
        """Registers a value provider for the items in templates only, asked after every source and
        every provider already added. Its values are never answered by name on their own. A provider
        that holds its values as strings is no place for secrets.

        :returns: this same collection, for fluent chaining
        :raises TypeError: ``value_provider`` is ``None``
        """
        if value_provider is None:
            raise TypeError("value_provider must not be None.")
        with self._gate:
            self._value_providers = (*self._value_providers, value_provider)
        return self

    def invalidate(self, name: str) -> bool:
        """Forgets ``name``'s resolved value, or which source holds it, so the next lookup reads it
        again - for every spelling of ``name`` that differs only in ASCII case, since each is looked
        up and kept separately: after a rotation, ``invalidate("conn")`` leaves no ``Conn`` holding
        the old value.

        :returns: ``True`` if anything was remembered for ``name`` in any spelling
        :raises TypeError: ``name`` is ``None``
        """
        if name is None:
            raise TypeError("name must not be None.")
        with self._gate:
            self._generation += 1
            forgot = [self._forget(spelling) for spelling in self._spellings.pop(_ascii_lower(name), [])]
            return any(forgot)

    def _forget(self, name: str) -> bool:
        # Drops what is remembered for name, in this spelling alone. The caller holds the gate.
        resolved = self._resolved.remove(_store_key(name))
        return self._plain.pop(name, None) is not None or resolved

    def _remembered(self, name: str) -> None:
        # Records that something was stored for name, forgetting the oldest of its spellings when that
        # makes more than MAX_CACHED_SPELLINGS: whoever chooses the names looked up could otherwise
        # have one value cached once for every way of writing its name. The caller holds the gate.
        spellings = self._spellings.setdefault(_ascii_lower(name), [])
        if name in spellings:
            return
        if len(spellings) >= self.MAX_CACHED_SPELLINGS:
            self._forget(spellings.pop(0))
        spellings.append(name)

    def clear(self) -> None:
        """Forgets every resolved value, and every source a value was found in."""
        with self._gate:
            self._generation += 1
            self._resolved.clear()
            self._plain.clear()
            self._spellings.clear()

    def decrypt(self, name: str, result: WritableBuffer) -> int:
        """:raises ConfigurationKeyError: ``name``'s value is a template naming a value nothing has
        :raises RuntimeError: ``name``'s value resolves to more than :attr:`max_resolved_length` bytes
        """
        with self._decrypt_span(name):
            key = _store_key(name)
            while True:
                written = self._resolved.decrypt(key, result)
                if written > 0:
                    return written

                location, source = self._locate(name)
                if location is not _Location.RESOLVED:
                    return 0 if source is None else source.decrypt(name, result)

    def find_max_decrypted_length(self, name: str) -> int | None:
        """:raises ConfigurationKeyError: ``name``'s value is a template naming a value nothing has
        :raises RuntimeError: ``name``'s value resolves to more than :attr:`max_resolved_length` bytes
        """
        key = _store_key(name)
        while True:
            max_length = self._resolved.find_max_decrypted_length(key)
            if max_length is not None:
                return max_length

            location, source = self._locate(name)
            if location is not _Location.RESOLVED:
                return None if source is None else source.find_max_decrypted_length(name)

    async def decrypt_async(self, name: str, result: WritableBuffer) -> int:
        """:raises ConfigurationKeyError: ``name``'s value is a template naming a value nothing has
        :raises RuntimeError: ``name``'s value resolves to more than :attr:`max_resolved_length` bytes
        """
        with self._decrypt_span(name):
            key = _store_key(name)
            while True:
                written = self._resolved.decrypt(key, result)
                if written > 0:
                    return written

                location, source = await self._locate_async(name)
                if location is not _Location.RESOLVED:
                    return 0 if source is None else await source.decrypt_async(name, result)

    async def find_max_decrypted_length_async(self, name: str) -> int | None:
        """:raises ConfigurationKeyError: ``name``'s value is a template naming a value nothing has
        :raises RuntimeError: ``name``'s value resolves to more than :attr:`max_resolved_length` bytes
        """
        key = _store_key(name)
        while True:
            max_length = self._resolved.find_max_decrypted_length(key)
            if max_length is not None:
                return max_length

            location, source = await self._locate_async(name)
            if location is not _Location.RESOLVED:
                return None if source is None else await source.find_max_decrypted_length_async(name)

    def _locate(self, name: str) -> tuple[_Location, ProtectedReadOnlyCache | None]:
        """Finds ``name``'s value outside the resolved store, resolving and caching it on the way
        when it is a template."""
        source = self._plain.get(name)
        if source is not None:
            return _Location.SOURCE, source

        generation = self._generation
        sources, value_providers = self._sources, self._value_providers
        source, max_length = self._find_source(sources, name)
        if source is None:
            return _Location.MISSING, None
        if not self._may_hold_templates(source):
            # Never read as a template: whoever wrote this value doesn't get to name other secrets.
            return self._remember(name, source, generation), source

        template, reader = self._read_template(source, name, max_length)
        if template is None or reader is None:
            return self._remember(name, source, generation), source

        try:
            found: dict[str, tuple[ProtectedReadOnlyCache, int]] = {}
            for key in dict.fromkeys(reader.keys()):
                holder, key_length = self._find_source(sources, key)
                if holder is not None:
                    found[key] = holder, key_length
            return self._resolve(name, template, reader, found=found, generation=generation, value_providers=value_providers), None
        except Exception as error:
            # The failure may be about reading one of the template's items, not name.
            quotes_names(error, *_names_of_items(reader, sources))
            raise
        finally:
            ArrayUtility.zero_memory(template)

    async def _locate_async(self, name: str) -> tuple[_Location, ProtectedReadOnlyCache | None]:
        source = self._plain.get(name)
        if source is not None:
            return _Location.SOURCE, source

        generation = self._generation
        sources, value_providers = self._sources, self._value_providers
        source, max_length = await self._find_source_async(sources, name)
        if source is None:
            return _Location.MISSING, None
        if not self._may_hold_templates(source):
            return self._remember(name, source, generation), source

        # The source has the value in hand now, so reading it doesn't fetch.
        template, reader = self._read_template(source, name, max_length)
        if template is None or reader is None:
            return self._remember(name, source, generation), source

        try:
            # Each key's holder is found here, without blocking; the resolve then reads each key from
            # its holder alone, which has it in hand, and asks no source ahead of it again.
            found: dict[str, tuple[ProtectedReadOnlyCache, int]] = {}
            for key in dict.fromkeys(reader.keys()):
                holder, key_length = await self._find_source_async(sources, key)
                if holder is not None:
                    found[key] = holder, key_length
            return self._resolve(name, template, reader, found=found, generation=generation, value_providers=value_providers), None
        except Exception as error:
            # The failure may be about reading one of the template's items, not name.
            quotes_names(error, *_names_of_items(reader, sources))
            raise
        finally:
            ArrayUtility.zero_memory(template)

    @staticmethod
    def _find_source(sources: tuple[ProtectedReadOnlyCache, ...], name: str) -> tuple[ProtectedReadOnlyCache | None, int]:
        """The first source holding ``name``, as ``ProtectedCacheCollection`` finds it, with its bound."""
        for source in sources:
            max_length = source.find_max_decrypted_length(name)
            if max_length is not None:
                return source, max_length
        return None, 0

    @staticmethod
    async def _find_source_async(sources: tuple[ProtectedReadOnlyCache, ...], name: str) -> tuple[ProtectedReadOnlyCache | None, int]:
        for source in sources:
            max_length = await source.find_max_decrypted_length_async(name)
            if max_length is not None:
                return source, max_length
        return None, 0

    def _read_template(self, source: ProtectedReadOnlyCache, name: str, max_length: int) -> tuple[bytearray | None, ConfigurationItemReader | None]:
        """Reads ``name``'s value from ``source``, returning it, exactly sized, with a reader that
        has read its items - or ``None``, the value already zeroed, when it holds none and no escaped
        item. A value whose only items are escaped (``$${name}``) is still returned, so the resolver
        turns each into its literal text (``${name}``) as it would beside other items."""
        value = bytearray(max_length)
        try:
            length = source.decrypt(name, value)
            reader = ConfigurationItemReader(self._token)
            with memoryview(value) as view:
                if not reader.read_keys(view[:length]) and not self._holds_escaped_item(value, length):
                    return None, None
                template = bytearray(view[:length])
            return template, reader
        finally:
            ArrayUtility.zero_memory(value)

    def _holds_escaped_item(self, value: bytearray, length: int) -> bool:
        """Whether ``value[:length]`` holds the token's escape sequence directly before its start
        sequence; never, for a token without an escape sequence. Searched in place, with no copy."""
        escape = self._token.escape_sequence
        if escape is None:
            return False
        return value.find((escape + self._token.start_sequence).encode("utf-8"), 0, length) >= 0

    def _remember(self, name: str, source: ProtectedReadOnlyCache, generation: int) -> _Location:
        with self._gate:
            if generation == self._generation:
                self._plain[name] = source
                self._remembered(name)
        return _Location.SOURCE

    def _resolve(
        self,
        name: str,
        template: bytearray,
        reader: ConfigurationItemReader,
        *,
        found: dict[str, tuple[ProtectedReadOnlyCache, int]],
        generation: int,
        value_providers: tuple[ValueProvider, ...],
    ) -> _Location:
        """Resolves ``template`` and caches the result under ``name`` - unless invalidate or clear
        was called since ``generation`` was read, when the result is dropped for the lookup to
        resolve again. ``found`` maps each of the template's keys a source holds to the first such
        source, and its bound: the key is read from that source alone, and a key no source holds
        from the value providers."""
        resolver = ConfigurationItemResolver(self._token, reader, _FoundValueProvider(found), *value_providers)
        bound = len(template) + sum(key_length for _, key_length in found.values())

        # The sources' bounds cover their values; a value provider's can't be known up front, so a
        # value from one may need a larger buffer.
        capacity = min(max(bound, 1), self._max_resolved_length)
        while True:
            resolved = bytearray(capacity)
            try:
                try:
                    written = resolver.resolve(template, resolved)
                except DestinationTooSmallError as error:
                    if capacity >= self._max_resolved_length:
                        raise RuntimeError(f"The value resolves to more than max_resolved_length ({self._max_resolved_length}) bytes.") from error
                    capacity = min(2 * capacity, self._max_resolved_length)
                    continue

                if written == 0:
                    return _Location.MISSING

                with self._gate:
                    if generation == self._generation:
                        with memoryview(resolved) as view:
                            self._resolved.set(_store_key(name), view[:written])
                        self._remembered(name)
                    return _Location.RESOLVED
            finally:
                ArrayUtility.zero_memory(resolved)

    def logged_names(self, name: str) -> list[str]:
        """Every name a failure looking ``name`` up in this collection could quote: ``name``, and what
        each source derives from it (:class:`hkdfguard.diagnostics.NameDeriver`). A failure about an
        item in ``name``'s template carries that item's names itself."""
        return logged_names(name, *self._sources)

    @contextmanager
    def _decrypt_span(self, name: str) -> Iterator[None]:
        # Current across an await too: OpenTelemetry's context lives in contextvars, which follow the task.
        telemetry = HkdfGuardTelemetry.CACHE
        with telemetry.start_span(SpanNames.Cache.DECRYPT, lambda: self.logged_names(name)) as span:
            if telemetry.sensitive_logging_enabled:
                telemetry.log_sensitive_operation(span, SpanNames.Cache.DECRYPT, {AttributeNames.NAME: str(name)})
            yield


class _FoundValueProvider(ValueProvider):
    """The template's keys, each read from the source already found holding it - so resolving asks
    no other source, and in particular no remote source ahead of it, again."""

    def __init__(self, found: dict[str, tuple[ProtectedReadOnlyCache, int]]) -> None:
        self._providers = {key: ProtectedCacheValueProvider(source) for key, (source, _) in found.items()}

    def try_get_bytes(self, key: str, destination: WritableBuffer) -> tuple[ValueStatus, int]:
        provider = self._providers.get(key)
        return (ValueStatus.NOT_FOUND, 0) if provider is None else provider.try_get_bytes(key, destination)

    def try_get_value(self, key: str) -> tuple[ValueStatus, str | None]:
        raise RuntimeError("A source's value isn't returned as a string.")


def _names_of_items(reader: ConfigurationItemReader, sources: tuple[ProtectedReadOnlyCache, ...]) -> list[str]:
    """Every name a failure reading the items ``reader`` read could quote."""
    return [name for key in dict.fromkeys(reader.keys()) for name in logged_names(key, *sources)]


def _ascii_lower(name: str) -> str:
    """``name`` with ASCII A-Z lowered and nothing else changed, as the caches match names."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in name)


def _store_key(name: str) -> str:
    """``name``'s key in the resolved store. The store matches names ignoring ASCII case, as every
    :class:`ProtectedCacheBase` does; this collection matches them exactly, as its sources may. So
    each name is stored under a spelling with no upper-case ASCII - ``!`` becomes ``!!``, and an
    upper-case letter ``!`` and its lower-case form - whose AAD no other name shares."""
    if name is None:
        raise TypeError("name must not be None.")
    if not any(c == "!" or "A" <= c <= "Z" for c in name):
        return name
    return "".join("!!" if c == "!" else "!" + c.lower() if "A" <= c <= "Z" else c for c in name)


class _ResolvedStore(ProtectedCacheBase):
    """The resolved values, encrypted and bound to their (store-key) names."""

    _counts_decrypts = False  # a collection's lookups aren't counted, only its sources'

    def set(self, key: str, plaintext: memoryview) -> None:
        """Encrypts ``plaintext`` under ``key``, replacing any value there; ``plaintext`` is zeroed."""
        self._put_entry(key, self._encrypt(key, plaintext))

    def remove(self, key: str) -> bool:
        return self._remove_entry(key)

    def _try_evict_retired(self, name: str, entry: KeyTrackingValue) -> bool:
        # A resolved value under a retired key is resolved again: dropping it makes the lookup a miss
        # here, and the collection then resolves the template. Removed only if it is still the entry
        # seen, so a value resolved meanwhile is kept.
        self._remove_entry_if(name, entry)
        return True

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
