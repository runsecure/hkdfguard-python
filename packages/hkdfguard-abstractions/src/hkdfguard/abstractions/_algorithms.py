"""The AEAD algorithms a data encryption key can be used with."""

from __future__ import annotations

from enum import IntEnum


class AeadAlgorithm(IntEnum):
    """The one AEAD a data encryption key is used with, for its whole life, everywhere: every
    encrypt and every decrypt under it (hkdfguard-dotnet docs/specs/native-integration-v1.md §7).

    Both seal into the same value, ``nonce(12) || ciphertext || tag(16)``, and nothing in a stored
    value says which made it: a key's version decides its key, and the key its algorithm. The values
    are the native library's constants (``HKDFGUARD_AEAD_*``), passed through unchanged.
    """

    AES_256_GCM = 1
    """AES-256-GCM, keyed by the DEK itself."""

    CHACHA20_POLY1305 = 2
    """ChaCha20-Poly1305, keyed by ``K_chacha``: a subkey the native library derives from the DEK
    (SP 800-108 HMAC-SHA256 counter mode, label ``hkdfguard-aead-v1``, context ``0x02``)."""
