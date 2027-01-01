"""The thumbprint rule ``CertificateOptions.thumbprint`` follows: a certificate's SHA-1 (40 hex digits)
or SHA-256 (64 hex digits) hash, written however an administrator copied it."""

from __future__ import annotations

import string
from typing import Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes

MAX_LENGTH: Final = 256
"""The longest thumbprint, separators and all, that is read."""

# U+200E, U+200F and U+FEFF are the invisible marks Windows' certificate dialog copies along.
_IGNORED: Final = frozenset(" \t:-\u200e\u200f\ufeff")
_HEX: Final = frozenset(string.hexdigits)


def normalize(thumbprint: str | None) -> str | None:
    """The thumbprint as upper-case hex alone, its separators and invisible marks removed; ``None`` if
    what's left isn't 40 or 64 hex digits, or if there is none."""
    if thumbprint is None or len(thumbprint) > MAX_LENGTH:
        return None
    digits = "".join(c for c in thumbprint if c not in _IGNORED)
    return digits.upper() if len(digits) in (40, 64) and _HEX.issuperset(digits) else None


def matches(certificate: x509.Certificate, normalized: str) -> bool:
    """Whether the certificate's hash - SHA-1 or SHA-256, by the normalized thumbprint's length - is it."""
    # SHA-1 because that is what Windows and macOS show as a thumbprint; a SHA-256 one is accepted too.
    algorithm = hashes.SHA1() if len(normalized) == 40 else hashes.SHA256()  # noqa: S303  # NOSONAR - see above
    return certificate.fingerprint(algorithm).hex().upper() == normalized


def of(certificate: x509.Certificate) -> str:
    """The certificate's SHA-1 thumbprint, as Windows and macOS show it: upper-case hex."""
    return certificate.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303  # NOSONAR - an identifier, for messages
