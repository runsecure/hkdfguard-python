"""AzureKeyVaultSecretCache's connections over real TLS, and its transport's through a proxy."""

from __future__ import annotations

from pathlib import Path

import pytest
from azure_key_vault_transport_test_support import Credential, KeyVaultConnectionContract
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cache._azure_key_vault_transport import KeyVaultTransport
from hkdfguard.cache.azurekeyvault import AzureKeyVaultSecretCache
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider, KeyRing


class TestAzureKeyVaultSecretCacheConnections(KeyVaultConnectionContract):
    def read(self, url: str, **options: object) -> None:
        with KeyRing(DefaultFormatProvider()) as ring:
            ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
            with AzureKeyVaultSecretCache(url, Credential(), ring, client_options={"retry_total": 0, **options}) as cache:
                cache.decrypt("item", bytearray(16))


def test_a_proxys_connections_dont_log_theirs_either(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "keys.log"))
    with KeyVaultTransport() as transport:
        adapter = transport.session.get_adapter("https://kv1.vault.azure.net/")
        for proxy in ("http://proxy.example:3128", "https://proxy.example:3128"):
            manager = adapter.proxy_manager_for(proxy)
            assert manager.connection_pool_kw["ssl_context"].keylog_filename is None
            assert manager is adapter.proxy_manager_for(proxy)
        assert manager.proxy_config.ssl_context.keylog_filename is None
