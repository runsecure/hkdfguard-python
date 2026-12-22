"""An AES-256-GCM crypto provider: revealed keys are refreshed in the background, every key's
encryption count is capped below the NIST random-nonce limit, and key access fails closed when
the KEK goes away."""

from hkdfguard.cryptoprovider.managed._pipeline import AesGcmPipelineDataProtector
from hkdfguard.cryptoprovider.managed._provider import AesGcmCryptoProvider, AesGcmCryptoProviderFactory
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
    "AesGcmCryptoProvider",
    "AesGcmCryptoProviderFactory",
    "AesGcmCryptoSession",
    "AesGcmPipelineDataProtector",
    "ChaCha20Poly1305CryptoSession",
    "EncryptionBudget",
    "create_session",
    "derive_chacha20_poly1305_key",
]
