"""A token protected once stops decrypting when the ring retires the key it was protected under;
keep_current, and protect given the ring, have it encrypted again on each rotation."""

from __future__ import annotations

import gc
import weakref
from collections.abc import Callable
from typing import Any

import pytest
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.integration.hashicorpvault import StaticVaultToken, VaultClient, VaultClientOptions
from hkdfguard.integration.hashicorpvault._http import decrypt_token
from vault_client_test_support import TOKEN, decrypt


def rotate(ring: DefaultKeyRing) -> None:
    """Adds a new current key, then retires the one it superseded."""
    version = ring.current_version
    ring.add(version + 1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
    with ring._lock:
        del ring._keys[version]


@pytest.fixture
def ring(make_ring: Callable[[], DefaultKeyRing]) -> DefaultKeyRing:
    return make_ring()


def test_a_token_protected_once_fails_once_its_key_retires_naming_the_cause(ring: DefaultKeyRing) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    token = StaticVaultToken.protect(protector, TOKEN)
    rotate(ring)
    with pytest.raises(RuntimeError, match="no longer holds") as raised:
        decrypt_token(protector, token.get_token())
    assert token.get_token() not in str(raised.value)
    assert raised.value.__context__ is None


def test_protect_with_the_ring_keeps_the_token_decrypting_across_rotations(ring: DefaultKeyRing) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    token = StaticVaultToken.protect(protector, TOKEN, ring)
    for _ in range(3):
        before = token.get_token()
        rotate(ring)
        gc.collect()
        assert token.get_token() != before
        assert decrypt(protector, token) == TOKEN


def test_a_rotation_while_protect_registers_is_not_missed(ring: DefaultKeyRing, monkeypatch: pytest.MonkeyPatch) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    register = ring.add_rotation_callback

    def rotate_first(callback: Callable[[int], None]) -> None:
        ring.add(2, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
        register(callback)

    monkeypatch.setattr(ring, "add_rotation_callback", rotate_first)
    token = StaticVaultToken.protect(protector, TOKEN, ring)
    with ring._lock:
        del ring._keys[1]
    assert decrypt(protector, token) == TOKEN


def test_keep_current_on_a_logins_token(ring: DefaultKeyRing) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    token = StaticVaultToken(protector.encrypt(TOKEN))
    assert token.keep_current(protector, ring) is token
    rotate(ring)
    assert decrypt(protector, token) == TOKEN


def test_a_token_the_protector_cant_decrypt_is_left_as_it_was(ring: DefaultKeyRing) -> None:
    other = ring.create_protector("another purpose").encrypt(TOKEN)
    token = StaticVaultToken(other).keep_current(ring.create_protector(VaultClient.TOKEN_PURPOSE), ring)
    rotate(ring)
    assert token.get_token() == other


def test_the_ring_does_not_keep_the_token_alive(ring: DefaultKeyRing) -> None:
    token = StaticVaultToken.protect(ring.create_protector(VaultClient.TOKEN_PURPOSE), TOKEN, ring)
    callback = weakref.ref(token._on_rotated)
    del token
    gc.collect()
    assert callback() is None


@pytest.mark.parametrize("missing", [0, 1])
def test_keep_current_refuses_none(ring: DefaultKeyRing, missing: int) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    arguments: list[Any] = [protector, ring]
    arguments[missing] = None
    with pytest.raises(TypeError):
        StaticVaultToken.protect(protector, TOKEN).keep_current(*arguments)


def test_from_environment_with_the_ring_keeps_vault_token_current(ring: DefaultKeyRing) -> None:
    protector = ring.create_protector(VaultClient.TOKEN_PURPOSE)
    options = VaultClientOptions.from_environment(protector, {"VAULT_TOKEN": TOKEN}, key_ring=ring)
    rotate(ring)
    assert isinstance(options.token, StaticVaultToken)
    assert decrypt(protector, options.token) == TOKEN
    with pytest.raises(TypeError):
        VaultClientOptions.from_environment(None, {}, key_ring=ring)
