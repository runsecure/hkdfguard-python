"""The managed sessions against the native library's known-answer vectors (hkdfguard-dotnet
docs/specs/native-integration-v1.md §7.3, §14.2).

``vectors/aead-sessions-v1-vectors.json`` is copied unchanged from ``hkdfguard-native-linux``
``docs/specs/aead-sessions-v1-vectors.json`` at commit ``e36006ea1d27767c93f0677169280f76be8aed29``
(2026-12-16). Never edit it: if the managed sessions and the vectors disagree, the managed code is
wrong, or the native spec must change first (aead-sessions-v1 §1.1).

Nothing may rely on ``K_chacha`` until ``test_k_chacha_matches_the_vectors`` passes: a wrong
derivation would make every ChaCha20-Poly1305 value from a pipeline fail on the host.

The sessions take raw sealed messages, so they see only the byte-level ``invalid`` vectors; every
vector, the base64-level ones too (padding, alphabet, whitespace, an ``enc::`` prefix), also goes
through :class:`InMemoryCryptoProvider`, which takes the value form and decodes it strictly.
"""

from __future__ import annotations

import base64
import json
import os
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from hkdfguard.abstractions import AeadAlgorithm, AeadValue, AuthenticationTagMismatchError
from hkdfguard.cryptoprovider.managed import (
    AesGcmCryptoSession,
    ChaCha20Poly1305CryptoSession,
    EncryptionBudget,
    InMemoryCryptoProvider,
    create_session,
    derive_chacha20_poly1305_key,
)

_VECTORS = Path(__file__).parent / "vectors" / "aead-sessions-v1-vectors.json"
_AUTH_FAILED = "CIPHERTEXT_AUTH_FAILED"
_MALFORMED = "CIPHERTEXT_MALFORMED"


@cache
def vectors() -> dict[str, Any]:
    with _VECTORS.open(encoding="utf-8") as file:
        loaded: dict[str, Any] = json.load(file)
    return loaded


def dek() -> bytearray:
    return bytearray.fromhex(vectors()["dek"])


def decoded(value: str) -> bytes | None:
    """The vector's value as bytes, or ``None`` if it isn't canonical, padded, standard base64 with
    no whitespace - a value only the strict decoder sees."""
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    return raw if base64.b64encode(raw).decode("ascii") == value else None


def _ids(kind: str) -> list[Any]:
    return [pytest.param(vector, id=vector["id"]) for vector in vectors()[kind]]


def _byte_level_invalid() -> list[Any]:
    return [pytest.param(vector, id=vector["id"]) for vector in vectors()["invalid"]
            if vector["expect"] in {_AUTH_FAILED, _MALFORMED} and decoded(vector["value"]) is not None]


def test_the_vectors_file_is_the_native_one() -> None:
    assert vectors()["spec"] == "docs/specs/aead-sessions-v1.md"
    assert {vector["algorithm"] for vector in vectors()["valid"]} == {AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305}


def test_k_chacha_matches_the_vectors() -> None:
    expected = vectors()["chachapoly_key"]
    kdf_input = bytes.fromhex(expected["kdf_input"])

    # The 27-byte input native §3.2 gives: [1]_32 || label || 0x00 || context || [256]_32.
    assert kdf_input == b"\x00\x00\x00\x01" + b"hkdfguard-aead-v1" + b"\x00" + b"\x02" + b"\x00\x00\x01\x00"
    # One block of HMAC-SHA256 over it, keyed by the DEK, is K_chacha.
    mac = HMAC(bytes(dek()), hashes.SHA256())
    mac.update(kdf_input)
    assert mac.finalize().hex() == expected["key"]

    destination = bytearray(32)
    derive_chacha20_poly1305_key(dek(), destination)
    assert destination.hex() == expected["key"]


def test_k_chacha_needs_32_byte_keys() -> None:
    with pytest.raises(ValueError, match="DEK"):
        derive_chacha20_poly1305_key(bytes(31), bytearray(32))
    with pytest.raises(ValueError, match="destination"):
        derive_chacha20_poly1305_key(dek(), bytearray(33))


@pytest.mark.parametrize("vector", _ids("valid"))
def test_every_valid_vector_decrypts(vector: dict[str, Any]) -> None:
    value = base64.b64decode(vector["value"], validate=True)
    session = create_session(AeadAlgorithm(vector["algorithm"]), dek())
    try:
        result = bytearray(len(value))
        written = session.decrypt(value, result, aad=bytes.fromhex(vector["aad"]))
        assert result[:written].hex() == vector["plaintext"]
    finally:
        session.close()


@pytest.mark.parametrize("vector", _ids("valid"))
def test_every_valid_vector_is_what_encrypt_writes_under_its_nonce(vector: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    nonce = bytes.fromhex(vector["nonce"])
    urandom = os.urandom
    monkeypatch.setattr(os, "urandom", lambda n: nonce if n == len(nonce) else urandom(n))
    session = create_session(AeadAlgorithm(vector["algorithm"]), dek())
    try:
        plaintext = bytearray.fromhex(vector["plaintext"])
        result = bytearray(len(plaintext) + 28)
        written = session.encrypt(plaintext, result, aad=bytes.fromhex(vector["aad"]))
        assert base64.b64encode(result[:written]).decode("ascii") == vector["value"]
        assert not any(plaintext)  # zeroed
    finally:
        session.close()


@pytest.mark.parametrize("vector", _byte_level_invalid())
def test_every_byte_level_invalid_vector_fails(vector: dict[str, Any]) -> None:
    value = decoded(vector["value"])
    assert value is not None
    session = create_session(AeadAlgorithm(vector["algorithm"]), dek())
    try:
        result = bytearray(max(len(value), 1))
        expected: type[Exception] = AuthenticationTagMismatchError if vector["expect"] == _AUTH_FAILED else ValueError
        with pytest.raises(expected):
            session.decrypt(value, result, aad=bytes.fromhex(vector["aad"]))
        assert not any(result)
    finally:
        session.close()


@pytest.mark.parametrize("vector", _ids("valid"))
def test_every_valid_vector_decrypts_in_the_value_form(vector: dict[str, Any]) -> None:
    assert AeadValue.is_canonical(vector["value"])
    with InMemoryCryptoProvider._from_dek(AeadAlgorithm(vector["algorithm"]), dek()) as provider:
        value = vector["value"].encode("ascii")
        result = bytearray(provider.get_max_plaintext_length(len(value)))
        written = provider.decrypt(value, bytes.fromhex(vector["aad"]), result)
        assert result[:written].hex() == vector["plaintext"]


def _value_form_invalid() -> list[Any]:
    return [pytest.param(vector, id=vector["id"]) for vector in vectors()["invalid"] if vector["expect"] in {_AUTH_FAILED, _MALFORMED}]


@pytest.mark.parametrize("vector", _value_form_invalid())
def test_every_invalid_vector_fails_in_the_value_form(vector: dict[str, Any]) -> None:
    value = vector["value"].encode("ascii")
    assert AeadValue.is_canonical(value) == (vector["expect"] == _AUTH_FAILED)
    with InMemoryCryptoProvider._from_dek(AeadAlgorithm(vector["algorithm"]), dek()) as provider:
        result = bytearray(b"\xaa" * (len(value) + 1))
        if vector["expect"] == _AUTH_FAILED:
            with pytest.raises(AuthenticationTagMismatchError):
                provider.decrypt(value, bytes.fromhex(vector["aad"]), result)
            plaintext_length = len(base64.b64decode(value, validate=True)) - AeadValue.OVERHEAD
            assert not any(result[:plaintext_length])
        else:
            with pytest.raises(ValueError, match="malformed"):
                provider.decrypt(value, bytes.fromhex(vector["aad"]), result)
            assert result == bytearray(b"\xaa" * len(result))


def test_the_value_form_sees_every_base64_level_vector() -> None:
    ids = {param.id for param in _value_form_invalid()}
    assert {"enc-prefix", "unpadded", "url-safe-alphabet", "embedded-newline", "trailing-newline", "empty", "too-short"} <= ids


def test_the_byte_level_invalid_vectors_include_every_authentication_failure() -> None:
    auth_failures = {vector["id"] for vector in vectors()["invalid"] if vector["expect"] == _AUTH_FAILED}
    assert auth_failures <= {param.id for param in _byte_level_invalid()}
    assert "wrong-algorithm" in auth_failures


@pytest.mark.parametrize("algorithm", [0, 3])
def test_an_unassigned_algorithm_is_refused_and_the_dek_zeroed(algorithm: int) -> None:
    assert algorithm in {vector["algorithm"] for vector in vectors()["invalid"] if vector["expect"] == "ALGORITHM_UNSUPPORTED"}
    key = dek()
    with pytest.raises(ValueError, match="not a supported AEAD algorithm"):
        create_session(algorithm, key)  # type: ignore[arg-type]
    assert not any(key)


def test_create_session_gives_each_algorithm_its_session() -> None:
    aes = create_session(AeadAlgorithm.AES_256_GCM, dek())
    chacha = create_session(AeadAlgorithm.CHACHA20_POLY1305, dek())
    try:
        assert type(aes) is AesGcmCryptoSession
        assert aes.algorithm is AeadAlgorithm.AES_256_GCM
        assert type(chacha) is ChaCha20Poly1305CryptoSession
        assert chacha.algorithm is AeadAlgorithm.CHACHA20_POLY1305
    finally:
        aes.close()
        chacha.close()


def test_a_chacha_session_keeps_k_chacha_only_zeroes_the_dek_and_zeroes_k_chacha_on_close() -> None:
    key = dek()
    session = ChaCha20Poly1305CryptoSession.from_dek(key)
    expected = bytearray(32)
    derive_chacha20_poly1305_key(dek(), expected)

    assert not any(key)
    assert session._key_buffer == expected
    session.close()
    assert not any(session._key_buffer)
    assert session.closed


def test_a_chacha_session_refuses_a_bad_dek_and_zeroes_it() -> None:
    with pytest.raises(ValueError, match="empty or all zero"):
        ChaCha20Poly1305CryptoSession.from_dek(bytearray(32))
    short = bytearray(b"\x01" * 31)
    with pytest.raises(ValueError, match="exactly 32"):
        ChaCha20Poly1305CryptoSession.from_dek(short)
    assert not any(short)


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_each_algorithm_round_trips_draws_on_its_budget_and_fails_closed(algorithm: AeadAlgorithm) -> None:
    budget = EncryptionBudget()
    session = create_session(algorithm, bytearray(os.urandom(32)), budget)
    plaintext = bytearray(b"orders")
    sealed = bytearray(len(plaintext) + 28)
    written = session.encrypt(plaintext, sealed, aad=b"aad")
    assert budget.count == 1

    result = bytearray(written)
    assert result[: session.decrypt(sealed[:written], result, aad=b"aad")] == b"orders"
    with pytest.raises(AuthenticationTagMismatchError):
        session.decrypt(sealed[:written], result, aad=b"other")

    session.close()
    with pytest.raises(Exception, match=f"This {algorithm.name} session has been closed"):
        session.encrypt(bytearray(b"x"), sealed)


def test_one_dek_under_the_two_algorithms_gives_values_neither_reads_for_the_other() -> None:
    key = os.urandom(32)
    aes = create_session(AeadAlgorithm.AES_256_GCM, bytearray(key))
    chacha = create_session(AeadAlgorithm.CHACHA20_POLY1305, bytearray(key))
    try:
        sealed = bytearray(34)
        written = aes.encrypt(bytearray(b"orders"), sealed)
        with pytest.raises(AuthenticationTagMismatchError):
            chacha.decrypt(sealed[:written], bytearray(written))
    finally:
        aes.close()
        chacha.close()
