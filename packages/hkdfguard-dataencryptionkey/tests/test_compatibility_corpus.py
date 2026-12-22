"""Every value in the compatibility corpora reads back to its plaintext (hkdfguard-dotnet
docs/specs/native-integration-v1.md §14.3).

- ``compatibility/corpus-python-0.9.2.json``: written by this repository before the native
  value-form change, at the commit its ``source.commit`` names, by a one-off generator that was
  then discarded, so later code can't regenerate it.
- ``compatibility/corpus-dotnet-0.9.2.json``: hkdfguard-dotnet's corpus, copied unchanged from
  ``test/HkdfGuard.DataEncryptionKey.Test/Compatibility/`` (generated there at ``c2fab4f``), so this
  port also reads what .NET wrote.

Neither file is ever edited. When the API changes, this test changes with it and the values stay.
Pipeline values are read through the protector the caches and the configuration provider use
(``ProtectedConfigurationPurpose.for_key(name)``), protector values through
``KeyRing.create_protector(name)``, from a ring holding the corpus DEK.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Buffer
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.abstractions import CryptoProvider, ProtectedConfigurationPurpose, WritableBuffer
from hkdfguard.cryptoprovider.aesgcm256 import AesGcmCryptoSession
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider, KeyRing

CORPORA = ("corpus-python-0.9.2.json", "corpus-dotnet-0.9.2.json")
_FOLDER = Path(__file__).parent / "compatibility"
_NONCE_AND_TAG = 12 + 16


@cache
def load(file_name: str) -> dict[str, Any]:
    with (_FOLDER / file_name).open(encoding="utf-8") as file:
        corpus: dict[str, Any] = json.load(file)
    return corpus


def entries() -> list[Any]:
    return [pytest.param(file_name, index, id=f"{file_name.split('-')[1]}-{index}")
            for file_name in CORPORA for index in range(len(load(file_name)["entries"]))]


class _FixedKeyProvider(CryptoProvider):
    """AES-256-GCM over the corpus DEK, as a revealed key file's provider decrypts."""

    def __init__(self, dek: bytes) -> None:
        self._session = AesGcmCryptoSession(bytearray(dek))

    def encrypt(self, plaintext: WritableBuffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        return self._session.encrypt(plaintext, result, aad=aad)

    def decrypt(self, ciphertext: Buffer, result: WritableBuffer, *, aad: Buffer = b"") -> int:
        return self._session.decrypt(ciphertext, result, aad=aad)

    def get_encrypted_allocation_length(self, length: int) -> int:
        return length + _NONCE_AND_TAG

    def get_decrypted_allocation_length(self, length: int) -> int:
        return max(0, length - _NONCE_AND_TAG)

    def close(self) -> None:
        self._session.close()


@pytest.mark.parametrize("file_name", CORPORA)
def test_the_corpus_covers_both_writers_at_every_length(file_name: str) -> None:
    corpus = load(file_name)
    values = [entry["value"] for entry in corpus["entries"]]

    assert corpus["algorithm"] == "Aes256Gcm"
    assert len(base64.b64decode(corpus["dek"], validate=True)) == 32
    assert len(corpus["source"]["commit"]) == 40
    assert {entry["kind"] for entry in corpus["entries"]} == {"pipeline", "protector"}
    assert any(entry["plaintext"] == "" for entry in corpus["entries"])
    # At the default limit: one more base64 block (4 characters) would pass it.
    limit = DefaultFormatProvider.DEFAULT_MAX_ENCRYPTED_LENGTH
    assert any(len(value) <= limit < len(value) + 4 for value in values)


def test_the_python_and_dotnet_corpora_cover_the_same_names_and_plaintexts() -> None:
    def shape(file_name: str) -> list[tuple[str, int, str, str]]:
        return [(e["kind"], e["keyVersion"], e["name"], e["plaintext"]) for e in load(file_name)["entries"]]

    assert shape("corpus-python-0.9.2.json") == shape("corpus-dotnet-0.9.2.json")


@pytest.mark.parametrize(("file_name", "index"), entries())
def test_every_entry_records_the_aad_its_writer_uses(file_name: str, index: int) -> None:
    entry = load(file_name)["entries"][index]

    expected = ProtectedConfigurationPurpose.aad_for(entry["name"]) if entry["kind"] == "pipeline" else entry["name"].encode("utf-8")
    assert base64.b64decode(entry["aad"], validate=True) == expected
    assert base64.b64decode(entry["plaintextBase64"], validate=True).decode("utf-8") == entry["plaintext"]
    assert entry["value"].startswith(f"enc::v{entry['keyVersion']}::")


@pytest.mark.parametrize(("file_name", "index"), entries())
def test_every_entry_decrypts_to_its_plaintext(file_name: str, index: int) -> None:
    corpus = load(file_name)
    entry = corpus["entries"][index]
    ring = KeyRing(DefaultFormatProvider())
    ring.add(entry["keyVersion"], DataEncryptionKey(_FixedKeyProvider(base64.b64decode(corpus["dek"]))))

    purpose = ProtectedConfigurationPurpose.for_key(entry["name"]) if entry["kind"] == "pipeline" else entry["name"]
    protector = ring.create_protector(purpose)
    result = bytearray(protector.get_max_decrypted_length(entry["value"]))
    written = protector.decrypt(entry["value"], result)

    assert result[:written].decode("utf-8") == entry["plaintext"]
