"""Managed AEAD for HkdfGuard: AES-256-GCM and ChaCha20-Poly1305 sessions, managed ephemeral keys
(:class:`InMemoryCryptoProvider`, minted by :class:`ManagedCryptoProviderFactory`), and the pipeline
data protector. Every key's encryption count is capped below the NIST random-nonce limit."""

from hkdfguard.cryptoprovider.managed._in_memory import InMemoryCryptoProvider, ManagedCryptoProviderFactory
from hkdfguard.cryptoprovider.managed._pipeline import AesGcmPipelineDataProtector
from hkdfguard.cryptoprovider.managed._session import (
    AeadCryptoSession,
    AesGcmCryptoSession,
    ChaCha20Poly1305CryptoSession,
    EncryptionBudget,
    create_session,
    derive_chacha20_poly1305_key,
)

__all__ = [
    "AeadCryptoSession",
    "AesGcmCryptoSession",
    "AesGcmPipelineDataProtector",
    "ChaCha20Poly1305CryptoSession",
    "EncryptionBudget",
    "InMemoryCryptoProvider",
    "ManagedCryptoProviderFactory",
    "create_session",
    "derive_chacha20_poly1305_key",
]
