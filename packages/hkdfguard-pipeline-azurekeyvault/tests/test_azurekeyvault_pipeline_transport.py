"""AzureKeyVaultSecretPipelineWriter's connections over real TLS."""

from __future__ import annotations

from azure_key_vault_transport_test_support import Credential, KeyVaultConnectionContract
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import PipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.pipeline.azurekeyvault import AzureKeyVaultSecretPipelineWriter


class TestAzureKeyVaultSecretPipelineWriterConnections(KeyVaultConnectionContract):
    def read(self, url: str, **options: object) -> None:
        with (PipelineDataProtector(DefaultFormatProvider(), 1, AeadAlgorithm.AES_256_GCM) as protector,
              AzureKeyVaultSecretPipelineWriter(url, Credential(), protector, ["Item"], client_options={"retry_total": 0, **options}) as writer):
            writer.pull_secrets()
