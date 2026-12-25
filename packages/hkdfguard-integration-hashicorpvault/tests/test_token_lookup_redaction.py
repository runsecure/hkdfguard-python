"""The token a lookup returns, as data.id, is overwritten before the response is parsed."""

from __future__ import annotations

import json

import pytest
from hkdfguard.abstractions import DataProtector
from hkdfguard.integration.hashicorpvault import StaticVaultToken, VaultRequestOptions
from hkdfguard.integration.hashicorpvault._response import find_data_ids, is_token_lookup
from vault_client_test_support import TOKEN, FakeVault, MakeClient

STARS = "*" * len(TOKEN)
OTHER = "hvs.SomeoneElses"


def data_id(response: object) -> str | None:
    value: str | None = response.data["id"].read_str()  # type: ignore[attr-defined]
    return value


@pytest.mark.parametrize(("url", "expected"), [
    ("https://v/v1/auth/token/lookup", True),
    ("https://v/v1/auth/token/lookup-self/", True),
    ("https://v/prefix/v1/ns/team/auth/token/lookup-self?x=1", True),
    ("https://v/v1/auth%2Ftoken/lookup", True),
    ("https://v/v1/auth/token/lookup-accessor", False),
    ("https://v/v1/secret/data/lookup", False),
])
def test_is_token_lookup(url: str, expected: bool) -> None:
    assert is_token_lookup(url) is expected


@pytest.mark.parametrize("path", ["auth/token/lookup", "auth/token/lookup-self", "ns1/auth/token/lookup"])
def test_a_lookup_never_returns_a_token_whosever_it_is(vault: FakeVault, make_client: MakeClient, path: str) -> None:
    vault.then(200, json.dumps({"data": {"id": OTHER, "policies": ["root"], "meta": {"id": "kept"}}}))
    response = make_client().read(path)
    assert response is not None and response.data is not None
    assert data_id(response) == "*" * len(OTHER)
    assert "kept" in response.data["meta"].to_json_text()


def test_the_generated_lookup_is_redacted(vault: FakeVault, make_client: MakeClient) -> None:
    vault.then(200, json.dumps({"data": {"id": TOKEN}}))
    response = make_client().auth.token_look_up_self()
    assert response is not None and data_id(response) == STARS


def test_a_lookup_reached_through_a_redirect_is_redacted(vault: FakeVault, make_client: MakeClient) -> None:
    vault.then(307, Location="/v1/auth/token/lookup").then(200, json.dumps({"data": {"id": OTHER}}))
    response = make_client(follow_redirects=True).read("somewhere")
    assert data_id(response) == "*" * len(OTHER)


def test_elsewhere_only_an_id_equal_to_the_token_sent_or_the_clients_own_is_redacted(
        vault: FakeVault, make_client: MakeClient, protector: DataProtector) -> None:
    client = make_client()
    # The client's own, escaped so it isn't byte for byte the token.
    vault.then(200, json.dumps({"data": {"id": TOKEN}}).replace("hvs", "h\\u0076s"))
    assert data_id(client.read("x")) == "*" * (len(TOKEN) + 5)
    # The request's token, and the client's though another was sent.
    options = VaultRequestOptions(token=StaticVaultToken.protect(protector, OTHER))
    for token in (OTHER, TOKEN):
        vault.then(200, json.dumps({"data": {"id": token}}))
        assert data_id(client.read("x", options)) == "*" * len(token)
    vault.then(200, json.dumps({"data": {"id": "42"}}))
    assert data_id(client.read("x")) == "42"


def test_an_unwrapped_lookup_is_redacted(vault: FakeVault, make_client: MakeClient, protector: DataProtector) -> None:
    vault.then(200, json.dumps({"data": {"id": TOKEN}}))
    assert data_id(make_client().unwrap(StaticVaultToken.protect(protector, OTHER))) == STARS


@pytest.mark.parametrize(("body", "expected"), [
    (b'{"data":{"id":"a","x":{"id":"b"},"id":"cd"},"id":"e"}', [b"a", b"cd"]),
    (b'{"d\\u0061ta":{"i\\u0064":"a"}}', [b"a"]),
    (b'{"data":{"id":7}}', []),
    (b'{"data":{"id":"a"', [b"a"]),
    (b'[{"data":{"id":"a"}}]', []),
    (b"", []),
])
def test_find_data_ids(body: bytes, expected: list[bytes]) -> None:
    assert [body[start:start + length] for start, length in find_data_ids(memoryview(body))] == expected


def test_a_raw_read_is_as_vault_sent_it(vault: FakeVault, make_client: MakeClient) -> None:
    vault.then(200, json.dumps({"data": {"id": TOKEN}}))
    with make_client().read_raw("auth/token/lookup-self") as raw:
        buffer = bytearray(256)
        assert TOKEN in buffer[:raw.readinto(buffer)].decode()
