"""The exceptions every HkdfGuard component raises beyond the built-in ones."""


class CryptographicError(Exception):
    """A cryptographic operation failed: a key is suspended or over its encryption limit, or a
    native library call returned an error."""


class AuthenticationTagMismatchError(CryptographicError):
    """AEAD decryption failed authentication: the ciphertext was altered, was encrypted under another
    key, or is being decrypted with different Additional Authenticated Data than it was encrypted
    with (e.g. under another name or configuration key). No plaintext is ever returned."""

    def __init__(self, message: str = "The computed authentication tag did not match the input authentication tag.") -> None:
        super().__init__(message)


class EncryptionLimitReachedError(CryptographicError):
    """A key can no longer encrypt; rotate it. Decryption still works. Raised when a managed key's
    encryption budget runs out, and when a native key passes its policy's limits (its encryption
    count, or ``encrypt_max_age_seconds``). A key ring holding the key as its current ephemeral
    version rotates early when it sees this; the call that saw it still raises. A
    :class:`CryptographicError`, so code that catches every cryptographic failure still catches it."""


class EncryptedFormatError(ValueError):
    """A formatted encrypted value is malformed - raised by EncryptedFormatProvider implementations."""


class InvalidKeyFileError(OSError):
    """A key file was opened, but does not hold a wrapped key: it is empty, the wrong size, holds what
    looks like an unwrapped key, or is not a valid wrapped payload - .NET's ``InvalidDataException``.
    An ``OSError``, so code that handles every way a key file can fail to load still catches it."""


class PlatformNotSupportedError(RuntimeError):
    """What was asked for needs something this process doesn't have: a key file or a native ephemeral
    key from a crypto provider factory without a native library, or an algorithm the platform has
    no implementation of - .NET's ``PlatformNotSupportedException``."""


class ObjectClosedError(RuntimeError):
    """The object has been closed; it can't be used any more."""


class KeyNotFoundError(LookupError):
    """No key is registered for the requested key ring version - or, from a
    :class:`SecretPipelineWriter`'s pull, a secret has no value: .NET's ``KeyNotFoundException``."""
