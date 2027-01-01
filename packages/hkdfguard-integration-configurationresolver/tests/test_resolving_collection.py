from __future__ import annotations

import asyncio
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from configurationresolver_test_support import FakeRemoteSecretCache, PlainSource, SettingsProvider, decrypt_text, decrypt_text_async, new_cache, new_ring
from hkdfguard.abstractions import AeadAlgorithm, ProtectedCacheBase, WritableBuffer
from hkdfguard.cache import ProtectedCacheCollection
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, KeyRing
from hkdfguard.diagnostics import AttributeNames, HkdfGuardTelemetry, SpanNames
from hkdfguard.integration.configurationresolver import (
    ConfigurationItemTokenBase,
    ConfigurationKeyError,
    ConfigurationKeyErrorCode,
    DefaultToken,
    DestinationTooSmallError,
    ResolvingProtectedCacheCollection,
)
from hkdfguard.integration.configurationresolver._resolving_collection import _store_key
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader, NumberDataPoint
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

CONN = "Host=db.internal;Password=s3cret"


@pytest.fixture
def ring() -> Iterator[KeyRing]:
    with new_ring() as ring:
        yield ring


def create(ring: KeyRing) -> tuple[ResolvingProtectedCacheCollection, PlainSource]:
    source = PlainSource(conn="Host=${host};Password=${password}", host="db.internal", password="s3cret")
    return ResolvingProtectedCacheCollection(ring).add(source, templates=True), source


def test_template_is_resolved_from_the_sources_and_cached(ring: KeyRing) -> None:
    collection, source = create(ring)

    assert decrypt_text(collection, "conn") == CONN
    assert decrypt_text(collection, "conn") == CONN

    # Read and resolved once; every later lookup decrypts the cached result.
    assert source.decrypt_count("conn") == 1
    assert source.decrypt_count("password") == 1


def test_the_collections_own_lookups_are_not_counted_only_its_sources(ring: KeyRing) -> None:
    reader = InMemoryMetricReader()
    provider = MeterProvider(metric_readers=[reader])
    HkdfGuardTelemetry.set_meter_provider(provider)
    try:
        cache = new_cache(ring, conn="Password=${password}", password="s3cret")
        collection = ResolvingProtectedCacheCollection(ring).add(cache, templates=True)
        result = bytearray(64)
        for _ in range(3):
            assert result[: collection.decrypt("conn", result)] == b"Password=s3cret"
        assert result[: asyncio.run(collection.decrypt_async("conn", result))] == b"Password=s3cret"

        data = reader.get_metrics_data()
        assert data is not None
        decrypts = [((p.attributes or {}).get(AttributeNames.RESULT), p.value) for rm in data.resource_metrics for sm in rm.scope_metrics
                    for m in sm.metrics for p in m.data.data_points
                    if isinstance(p, NumberDataPoint) and (p.attributes or {}).get(AttributeNames.OPERATION_NAME) == SpanNames.Cache.DECRYPT]
        assert decrypts == [("success", 2)]  # the template and the item it names, each read once
    finally:
        HkdfGuardTelemetry.set_meter_provider(None)
        provider.shutdown()


def test_template_is_resolved_by_a_first_decrypt_without_sizing_first(ring: KeyRing) -> None:
    collection, _ = create(ring)
    async_collection, _ = create(ring)

    result = bytearray(64)
    assert result[: collection.decrypt("conn", result)].decode() == CONN
    result = bytearray(64)
    assert result[: asyncio.run(async_collection.decrypt_async("conn", result))].decode() == CONN


def test_resolved_value_is_cached_encrypted_not_as_the_sources_values(ring: KeyRing) -> None:
    collection, _ = create(ring)

    max_length = collection.find_max_decrypted_length("conn")

    # The bound comes from the encrypted value's length: at least the 32-byte resolved value it
    # encloses, and never more than base64 padding (2 bytes) past it.
    assert max_length is not None
    assert len(CONN) <= max_length <= len(CONN) + 2


def test_value_without_items_is_answered_by_its_source_which_is_remembered(ring: KeyRing) -> None:
    collection, source = create(ring)

    assert decrypt_text(collection, "password") == "s3cret"
    assert decrypt_text(collection, "password") == "s3cret"

    # One search through the sources, then only the lookups the remembered source answers.
    assert source.length_lookup_count("password") == 3
    assert source.decrypt_count("password") == 3


def test_missing_name_is_reported_missing(ring: KeyRing) -> None:
    collection, _ = create(ring)

    assert collection.decrypt("absent", bytearray(16)) == 0
    assert collection.find_max_decrypted_length("absent") is None
    assert asyncio.run(collection.decrypt_async("absent", bytearray(16))) == 0
    assert asyncio.run(collection.find_max_decrypted_length_async("absent")) is None


def test_sources_are_checked_in_order_for_names_and_items(ring: KeyRing) -> None:
    first = PlainSource(conn="${password}", password="first")
    second = PlainSource(conn="ignored", password="second", **{"only-second": "${password}"})
    collection = ResolvingProtectedCacheCollection(ring).add(first, templates=True).add(second, templates=True)

    assert decrypt_text(collection, "conn") == "first"
    assert decrypt_text(collection, "only-second") == "first"
    assert second.decrypt_count("conn") == 0


def test_only_a_source_added_for_templates_has_its_values_resolved(ring: KeyRing) -> None:
    # Whoever can write one value in the store must not get another secret put into it.
    templates = PlainSource(conn="Host=${host};Password=${password}")
    store = PlainSource(host="db.internal", password="s3cret", note="see ${password}", escaped="$${password}")
    collection = ResolvingProtectedCacheCollection(ring).add(templates, templates=True).add(store)

    # A template names values in any source; a value from the store is answered as it is.
    assert decrypt_text(collection, "conn") == CONN
    assert store.decrypt_count("password") == 1
    assert decrypt_text(collection, "note") == "see ${password}"
    assert asyncio.run(decrypt_text_async(collection, "note")) == "see ${password}"
    assert decrypt_text(collection, "escaped") == "$${password}"
    assert store.decrypt_count("password") == 1


def test_no_source_holds_templates_unless_it_is_added_for_them(ring: KeyRing) -> None:
    source = PlainSource(conn="Host=${host}", host="db.internal", broken="${absent}")
    collection = ResolvingProtectedCacheCollection(ring).add(source)

    assert decrypt_text(collection, "conn") == "Host=${host}"
    assert decrypt_text(collection, "broken") == "${absent}"
    assert source.decrypt_count("host") == 0


def test_value_providers_supply_items_after_the_sources_growing_the_buffer_when_needed(ring: KeyRing) -> None:
    large = "x" * 5000
    source = PlainSource(conn="Host=${host};Blob=${blob}", host="from-source")
    collection = ResolvingProtectedCacheCollection(ring).add(source, templates=True).add_value_provider(SettingsProvider(host="ignored", blob=large))

    assert decrypt_text(collection, "conn") == f"Host=from-source;Blob={large}"


def test_value_providers_are_not_answered_by_name_on_their_own(ring: KeyRing) -> None:
    collection = ResolvingProtectedCacheCollection(ring).add_value_provider(SettingsProvider(host="db"))

    assert collection.find_max_decrypted_length("host") is None


def test_resolved_value_longer_than_max_resolved_length_raises(ring: KeyRing) -> None:
    collection = (
        ResolvingProtectedCacheCollection(ring, max_resolved_length=16)
        .add(PlainSource(conn="${blob}"), templates=True)
        .add_value_provider(SettingsProvider(blob="x" * 17))
    )

    with pytest.raises(RuntimeError) as raised:
        collection.decrypt("conn", bytearray(64))

    assert isinstance(raised.value.__cause__, DestinationTooSmallError)


def test_max_resolved_length_and_token_default_and_reject_invalid_values(ring: KeyRing) -> None:
    collection = ResolvingProtectedCacheCollection(ring)

    assert collection.max_resolved_length == ResolvingProtectedCacheCollection.DEFAULT_MAX_RESOLVED_LENGTH
    assert isinstance(collection.token, DefaultToken)
    with pytest.raises(ValueError):
        ResolvingProtectedCacheCollection(ring, max_resolved_length=0)


def test_escaped_item_in_a_template_source_reads_as_literal_text_with_no_other_items(ring: KeyRing) -> None:
    # pipeline-names-and-template-escapes-v1 §6: an escape alone still goes through the resolver.
    source = PlainSource(escaped="pa$${ss}word", mixed="pa$${ss}word${host}", host="db", ss="unused")
    collection = ResolvingProtectedCacheCollection(ring).add(source, templates=True)

    assert decrypt_text(collection, "escaped") == "pa${ss}word"
    assert asyncio.run(decrypt_text_async(ResolvingProtectedCacheCollection(ring).add(source, templates=True), "escaped")) == "pa${ss}word"
    assert decrypt_text(collection, "mixed") == "pa${ss}worddb"
    assert source.decrypt_count("ss") == 0


def test_escaped_item_in_a_plain_source_reads_verbatim(ring: KeyRing) -> None:
    source = PlainSource(escaped="pa$${ss}word")
    collection = ResolvingProtectedCacheCollection(ring).add(source)

    assert decrypt_text(collection, "escaped") == "pa$${ss}word"


def test_token_without_an_escape_answers_a_value_without_items_as_it_is(ring: KeyRing) -> None:
    # With no escape sequence, "$$" and "$${" are ordinary text.
    source = PlainSource(text="pa$${word", other="pa$${{host}}", host="db")
    collection = ResolvingProtectedCacheCollection(ring, token=ConfigurationItemTokenBase("{{", "}}")).add(source, templates=True)

    assert decrypt_text(collection, "text") == "pa$${word"
    assert decrypt_text(collection, "other") == "pa$$db"


def test_custom_token_marks_items(ring: KeyRing) -> None:
    source = PlainSource(conn="Host={{host}};Literal=${host}", host="db")
    collection = ResolvingProtectedCacheCollection(ring, token=ConfigurationItemTokenBase("{{", "}}")).add(source, templates=True)

    assert decrypt_text(collection, "conn") == "Host=db;Literal=${host}"


def test_template_naming_a_missing_value_raises(ring: KeyRing) -> None:
    collection = ResolvingProtectedCacheCollection(ring).add(PlainSource(conn="${absent}"), templates=True)

    with pytest.raises(ConfigurationKeyError) as raised:
        collection.decrypt("conn", bytearray(64))
    assert raised.value.error is ConfigurationKeyErrorCode.NOT_FOUND
    with pytest.raises(ConfigurationKeyError):
        collection.find_max_decrypted_length("conn")
    with pytest.raises(ConfigurationKeyError):
        asyncio.run(collection.decrypt_async("conn", bytearray(64)))
    with pytest.raises(ConfigurationKeyError):
        asyncio.run(collection.find_max_decrypted_length_async("conn"))


def test_template_resolving_to_nothing_is_reported_missing(ring: KeyRing) -> None:
    collection = ResolvingProtectedCacheCollection(ring).add(PlainSource(conn="${empty}"), templates=True).add_value_provider(SettingsProvider(empty=""))

    assert collection.find_max_decrypted_length("conn") is None
    assert collection.decrypt("conn", bytearray(16)) == 0


def test_a_source_that_raises_fails_the_lookup(ring: KeyRing) -> None:
    class Refusing(PlainSource):
        def find_max_decrypted_length(self, name: str) -> int | None:
            raise PermissionError("access denied")

    collection = ResolvingProtectedCacheCollection(ring).add(PlainSource(conn="${remote}"), templates=True).add(Refusing())

    with pytest.raises(PermissionError):
        collection.decrypt("conn", bytearray(64))
    with pytest.raises(PermissionError):
        collection.find_max_decrypted_length("absent")


def test_resolved_value_is_kept_until_invalidated(ring: KeyRing) -> None:
    collection, source = create(ring)
    assert decrypt_text(collection, "conn") == CONN

    source["password"] = "rotated"
    assert decrypt_text(collection, "conn") == CONN

    assert collection.invalidate("conn")
    assert decrypt_text(collection, "conn") == "Host=db.internal;Password=rotated"
    assert not collection.invalidate("never-looked-up")


def test_invalidate_forgets_which_source_holds_a_plain_value(ring: KeyRing) -> None:
    first = PlainSource()
    second = PlainSource(password="second")
    collection = ResolvingProtectedCacheCollection(ring).add(first).add(second)
    assert decrypt_text(collection, "password") == "second"

    first["password"] = "first"
    assert decrypt_text(collection, "password") == "second"

    assert collection.invalidate("password")
    assert decrypt_text(collection, "password") == "first"


def test_invalidate_forgets_every_case_spelling_of_a_resolved_value(ring: KeyRing) -> None:
    cache = new_cache(ring, conn="Host=${host};Password=${password}", host="db.internal", password="s3cret")
    collection = ResolvingProtectedCacheCollection(ring).add(cache, templates=True)
    for spelling in ("conn", "Conn", "CONN"):
        assert decrypt_text(collection, spelling) == CONN

    cache.add_or_update("password", "rotated")
    assert collection.invalidate("cOnN")

    for spelling in ("conn", "Conn", "CONN"):
        assert decrypt_text(collection, spelling) == "Host=db.internal;Password=rotated"


def test_invalidate_forgets_every_case_spelling_of_a_plain_value(ring: KeyRing) -> None:
    first = new_cache(ring)
    second = new_cache(ring, password="second")
    collection = ResolvingProtectedCacheCollection(ring).add(first).add(second)
    assert decrypt_text(collection, "password") == "second"
    assert decrypt_text(collection, "Password") == "second"

    first.add("password", "first")
    assert collection.invalidate("PASSWORD")

    assert decrypt_text(collection, "password") == "first"
    assert decrypt_text(collection, "Password") == "first"


def test_invalidate_leaves_names_that_arent_a_case_spelling_of_it(ring: KeyRing) -> None:
    source = PlainSource(conn="${host}!", Conn="${host}?", conns="${host}.", host="h")
    collection = ResolvingProtectedCacheCollection(ring).add(source, templates=True)
    for name in ("conn", "Conn", "conns"):
        decrypt_text(collection, name)
    source["host"] = "h2"

    assert collection.invalidate("CONN")

    assert decrypt_text(collection, "conn") == "h2!"
    assert decrypt_text(collection, "Conn") == "h2?"
    assert decrypt_text(collection, "conns") == "h."
    assert not collection.invalidate("conn!")


def spelling(name: str, i: int) -> str:
    """name in its i-th ASCII-case spelling: bit j of i upper-cases letter j."""
    return "".join(c.upper() if i >> j & 1 else c for j, c in enumerate(name))


def test_spellings_of_one_name_are_kept_up_to_a_limit_the_oldest_forgotten_first(ring: KeyRing) -> None:
    # Security review P-10: one value can't be cached once for every way of writing its name.
    limit = ResolvingProtectedCacheCollection.MAX_CACHED_SPELLINGS
    source = PlainSource(value="v")
    for i in range(limit + 1):
        source[spelling("template", i)] = "${value}"
        source[spelling("literal", i)] = "x"
    collection = ResolvingProtectedCacheCollection(ring).add(source, templates=True)
    result = bytearray(16)
    for name in ("template", "literal"):
        for i in range(limit + 1):
            assert collection.decrypt(spelling(name, i), result) == 1

    for i in reversed(range(limit + 1)):
        looked_up = 2 if i == 0 else 1  # the first was forgotten when the last was remembered
        collection.decrypt(spelling("template", i), result)
        assert source.decrypt_count(spelling("template", i)) == looked_up
        collection.decrypt(spelling("literal", i), result)
        assert source.length_lookup_count(spelling("literal", i)) == looked_up


def test_clear_forgets_everything(ring: KeyRing) -> None:
    collection, source = create(ring)
    decrypt_text(collection, "conn")
    decrypt_text(collection, "host")

    source["host"] = "db2"
    source["password"] = "rotated"
    collection.clear()

    assert decrypt_text(collection, "conn") == "Host=db2;Password=rotated"
    assert decrypt_text(collection, "host") == "db2"


def test_invalidate_during_a_resolve_keeps_its_result_out_of_the_cache(ring: KeyRing) -> None:
    collection, source = create(ring)

    def rotate() -> None:
        source["password"] = "rotated"
        collection.invalidate("conn")

    source.on_first_decrypt = ("password", rotate)

    # The first resolution read the old value's length, so it is dropped and the lookup resolves again.
    result = bytearray(64)
    assert result[: collection.decrypt("conn", result)].decode() == "Host=db.internal;Password=rotated"
    assert source.decrypt_count("conn") == 2

    assert result[: collection.decrypt("conn", result)].decode() == "Host=db.internal;Password=rotated"
    assert source.decrypt_count("conn") == 2


def test_clear_during_a_plain_lookup_does_not_remember_the_source(ring: KeyRing) -> None:
    collection, source = create(ring)
    source.on_first_decrypt = ("host", collection.clear)

    assert decrypt_text(collection, "host") == "db.internal"
    lookups = source.length_lookup_count("host")

    assert decrypt_text(collection, "host") == "db.internal"
    assert source.length_lookup_count("host") == lookups + 1


def test_names_match_exactly_even_where_the_resolved_store_ignores_case(ring: KeyRing) -> None:
    source = PlainSource(
        Db="upper ${value}",
        db="lower ${value}",
        aB="camel ${value}",
        value="v",
        **{"a!b": "bang ${value}", "a!!b": "double ${value}", "app/Db-1": "path ${value}"},
    )
    collection = ResolvingProtectedCacheCollection(ring).add(source, templates=True)

    assert decrypt_text(collection, "Db") == "upper v"
    assert decrypt_text(collection, "db") == "lower v"
    assert decrypt_text(collection, "a!b") == "bang v"
    assert decrypt_text(collection, "aB") == "camel v"
    assert decrypt_text(collection, "a!!b") == "double v"
    assert decrypt_text(collection, "app/Db-1") == "path v"
    assert decrypt_text(collection, "Db") == "upper v"


def test_store_key_has_no_upper_case_ascii_and_no_two_names_share_an_aad() -> None:
    names = ["", "db", "Db", "DB", "dB", "!", "!!", "!d", "!D", "a!b", "aB", "a!!b", "a!Bb", "app/Db-1", "café", "CAFÉ"]
    aads: dict[bytes, str] = {}
    for name in names:
        key = _store_key(name)
        assert not any("A" <= c <= "Z" for c in key), (name, key)
        aad = ProtectedCacheBase.aad_for(key)
        assert aad not in aads, (name, aads.get(aad))
        aads[aad] = name


def test_async_lookups_resolve_from_a_remote_source_without_blocking_fetches(ring: KeyRing) -> None:
    remote = FakeRemoteSecretCache(ring, conn="Host=${host};Password=${password}", host="db.internal", password="s3cret")
    collection = ResolvingProtectedCacheCollection(ring).add(remote, templates=True)

    async def lookups() -> None:
        max_length = await collection.find_max_decrypted_length_async("conn")
        assert max_length is not None
        result = bytearray(max_length)
        assert result[: await collection.decrypt_async("conn", result)].decode() == CONN
        assert await collection.find_max_decrypted_length_async("conn") == max_length

        # A plain value, found and then remembered.
        assert (await collection.find_max_decrypted_length_async("host") or 0) > 0
        assert await decrypt_text_async(collection, "password") == "s3cret"

    asyncio.run(lookups())

    assert remote.fetches == []
    assert sorted(remote.async_fetches) == ["conn", "host", "password"]


def test_async_lookup_after_the_template_was_invalidated_resolves_again(ring: KeyRing) -> None:
    collection, source = create(ring)
    assert (asyncio.run(collection.find_max_decrypted_length_async("conn")) or 0) > 0

    source["password"] = "rotated"
    collection.invalidate("conn")

    result = bytearray(64)
    assert result[: asyncio.run(collection.decrypt_async("conn", result))].decode() == "Host=db.internal;Password=rotated"


def test_concurrent_lookups_all_see_the_resolved_value(ring: KeyRing) -> None:
    collection, _ = create(ring)

    def lookup(index: int) -> str:
        if index % 8 == 0:
            collection.invalidate("conn")
        result = bytearray(64)
        return result[: collection.decrypt("conn", result)].decode()

    with ThreadPoolExecutor(8) as pool:
        assert set(pool.map(lookup, range(64))) == {CONN}


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    original_logging = HkdfGuardTelemetry.CACHE.sensitive_logging_enabled
    HkdfGuardTelemetry.set_tracer_provider(provider)
    HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = True
    try:
        yield exporter
    finally:
        HkdfGuardTelemetry.CACHE.sensitive_logging_enabled = original_logging
        HkdfGuardTelemetry.set_tracer_provider(None)


def test_sensitive_logging_records_the_name(ring: KeyRing, spans: InMemorySpanExporter) -> None:
    collection, _ = create(ring)

    assert decrypt_text(collection, "password") == "s3cret"

    names = [
        event.attributes.get(AttributeNames.NAME)
        for span in spans.get_finished_spans()
        if span.name == SpanNames.Cache.DECRYPT
        for event in span.events
        if event.attributes is not None
    ]
    assert "password" in names


def test_members_reject_none_arguments(ring: KeyRing) -> None:
    collection = ResolvingProtectedCacheCollection(ring)

    with pytest.raises(TypeError):
        ResolvingProtectedCacheCollection(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        collection.add(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        collection.add_value_provider(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        collection.invalidate(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        collection.decrypt(None, bytearray(1))  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        collection.find_max_decrypted_length(None)  # type: ignore[arg-type]


# --- Key retirement (M3) ----------------------------------------------------------------------


def test_a_resolved_value_under_a_retired_key_is_resolved_again(ring: KeyRing) -> None:
    collection, source = create(ring)
    assert decrypt_text(collection, "conn") == CONN

    ring.add(2, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
    with ring._lock:  # retire version 1, as the ring does once a superseded ephemeral key's retention runs out
        del ring._keys[1]
    source["password"] = "rotated"

    assert decrypt_text(collection, "conn") == "Host=db.internal;Password=rotated"
    assert source.decrypt_count("conn") == 2
    assert decrypt_text(collection, "conn") == "Host=db.internal;Password=rotated"
    assert source.decrypt_count("conn") == 2


def test_async_resolve_never_asks_a_source_ahead_of_a_keys_holder_synchronously(ring: KeyRing) -> None:
    # A remote source ahead that holds none of the template's keys: a blocking ask would fetch from it
    # on the event loop, since a remote cache doesn't remember a name it hasn't got.
    remote = FakeRemoteSecretCache(ring, unrelated="x")
    local = PlainSource(conn="Host=${host};Password=${password}", host="db.internal", password="s3cret")
    collection = ResolvingProtectedCacheCollection(ring).add(remote).add(local, templates=True)

    assert asyncio.run(decrypt_text_async(collection, "conn")) == CONN

    assert remote.fetches == []
    assert sorted(remote.async_fetches) == ["conn", "host", "password"]


def test_a_resolve_reads_each_key_from_the_source_found_holding_it_once(ring: KeyRing) -> None:
    first = PlainSource(host="db.internal")
    second = PlainSource(conn="Host=${host};Password=${password};Again=${password}", password="s3cret")
    collection = ResolvingProtectedCacheCollection(ring).add(first).add(second, templates=True)

    assert decrypt_text(collection, "conn") == "Host=db.internal;Password=s3cret;Again=s3cret"

    # password is looked for once in the first source, while finding its holder, and not again.
    assert first.length_lookup_count("password") == 1
    assert first.decrypt_count("password") == 0


class _FailingSource(PlainSource):
    def decrypt(self, name: str, result: WritableBuffer) -> int:
        if name == "db-password":
            raise ConnectionError(f"GET /{name} failed")
        return super().decrypt(name, result)


@pytest.mark.parametrize("use_async", [False, True])
def test_a_failure_reading_an_item_is_traced_without_its_name(ring: KeyRing, use_async: bool) -> None:
    source = _FailingSource(conn="Password=${db-password}")
    source["db-password"] = "s3cret"
    # Nested, so the outer collection's span doesn't know the template's items.
    collection = ProtectedCacheCollection().add(ResolvingProtectedCacheCollection(ring).add(source, templates=True))
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    HkdfGuardTelemetry.set_tracer_provider(provider)
    try:
        with pytest.raises(ConnectionError, match="db-password"):
            if use_async:
                asyncio.run(collection.decrypt_async("conn", bytearray(64)))
            else:
                collection.decrypt("conn", bytearray(64))
    finally:
        HkdfGuardTelemetry.set_tracer_provider(None)

    shown = "".join(span.to_json() for span in exporter.get_finished_spans())
    assert "db-password" not in shown and "GET /[redacted] failed" in shown
