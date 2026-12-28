"""The value form every crypto provider speaks."""

from __future__ import annotations

import binascii
import re
from collections.abc import Buffer
from typing import Final

from hkdfguard.abstractions._buffers import WritableBuffer

_ALPHABET: Final = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
# Standard alphabet, '=' only as one or two trailing padding characters. Trailing bits are checked apart.
_SHAPE: Final = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_PAD: Final = ord("=")


def _sextet(c: int) -> int:
    return _ALPHABET.index(c)


class AeadValue:
    """The value form every :class:`~hkdfguard.abstractions.CryptoProvider` speaks (native §3.4):
    ``base64(nonce(12) || ciphertext || tag(16))`` in the standard alphabet, padded, canonical, as
    ASCII bytes with no NUL and no whitespace. It is exactly the text after ``enc::v<n>::``, the same
    for both algorithms, so formatting and parsing a value only copy it.

    A value is ciphertext, not a secret: nothing here zeroes it.
    """

    NONCE_LENGTH: Final = 12
    """The AEAD nonce's length, in bytes."""
    TAG_LENGTH: Final = 16
    """The AEAD tag's length, in bytes."""
    OVERHEAD: Final = NONCE_LENGTH + TAG_LENGTH
    """What sealing adds to a plaintext before it is encoded: the nonce and the tag."""
    MIN_LENGTH: Final = 40
    """The shortest value: an empty plaintext's, ``get_length(0)``."""

    @staticmethod
    def get_length(plaintext_length: int) -> int:
        """The value's length for ``plaintext_length`` bytes of plaintext: ``4 * ((n + 30) // 3)``.

        :raises ValueError: ``plaintext_length`` is negative
        """
        if plaintext_length < 0:
            raise ValueError(f"plaintext_length must not be negative; it is {plaintext_length}.")
        return 4 * ((plaintext_length + 30) // 3)

    @staticmethod
    def get_max_plaintext_length(value_length: int) -> int:
        """An upper bound on the plaintext in a value of ``value_length`` bytes or characters:
        ``max(0, m // 4 * 3 - 28)``. Exact for a canonical value with no padding, and at most two over
        otherwise - always safe to size a result buffer to."""
        return max(0, value_length // 4 * 3 - AeadValue.OVERHEAD)

    @staticmethod
    def is_canonical(value: str | Buffer) -> bool:
        """Whether ``value`` (a ``str``, or ASCII bytes) is a canonical value, as the native library
        accepts one: at least :attr:`MIN_LENGTH` characters, a multiple of 4, only the standard
        alphabet with '=' padding at the end alone, and zero bits after the last encoded byte.
        Refuses whitespace, line endings, the URL-safe alphabet and any prefix.

        Not constant-time: a value is ciphertext, so where it fails reveals nothing an attacker
        didn't send."""
        if isinstance(value, str):
            if not value.isascii():
                return False
            data = value.encode("ascii")
        else:
            data = bytes(memoryview(value).cast("B"))
        if len(data) < AeadValue.MIN_LENGTH or len(data) % 4 or _SHAPE.fullmatch(data) is None:
            return False
        if data[-1] != _PAD:
            return True
        if data[-2] == _PAD:
            return _sextet(data[-3]) & 0x0F == 0  # "==": the low four bits of the character before
        return _sextet(data[-2]) & 0x03 == 0  # "x=": the low two bits of x

    @staticmethod
    def encode(sealed_message: Buffer, value: WritableBuffer) -> int:
        """Encodes a sealed message, ``nonce || ciphertext || tag``, into its value.

        :returns: the value's length
        :raises ValueError: ``sealed_message`` is shorter than :attr:`OVERHEAD`, or ``value`` is too small
        """
        source = memoryview(sealed_message).cast("B")
        if len(source) < AeadValue.OVERHEAD:
            raise ValueError("A sealed message is at least the nonce and the tag.")
        output = memoryview(value).cast("B")
        length = (len(source) + 2) // 3 * 4
        if len(output) < length:
            raise ValueError("Value buffer too small.")
        output[:length] = binascii.b2a_base64(source, newline=False)
        return length

    @staticmethod
    def try_decode(value: Buffer, sealed_message: WritableBuffer) -> int | None:
        """Decodes a canonical value into its sealed message, ``nonce || ciphertext || tag``. A value
        that isn't canonical (:meth:`is_canonical`) is refused before anything is written.

        :param sealed_message: at least ``len(value) // 4 * 3`` bytes
        :returns: the sealed message's length, or ``None`` if the value isn't canonical
        :raises ValueError: ``sealed_message`` is too small
        """
        source = memoryview(value).cast("B")
        if not AeadValue.is_canonical(source):
            return None
        output = memoryview(sealed_message).cast("B")
        if len(output) < len(source) // 4 * 3:
            raise ValueError("Destination too small.")
        decoded = binascii.a2b_base64(source, strict_mode=True)
        output[: len(decoded)] = decoded
        return len(decoded)
