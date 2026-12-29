"""The interfaces every HkdfGuard component is written against, the rules every port shares
(service names, configuration purposes, cache AADs), the protected-cache base class, the strict
JSON reader the remote caches parse secrets with, and the destinations a pipeline
writes a process's standard input through."""

from hkdfguard.abstractions._aead_value import AeadValue
from hkdfguard.abstractions._algorithms import AeadAlgorithm, EphemeralKeyStorage
from hkdfguard.abstractions._buffers import ArrayUtility, Utf8, WritableBuffer
from hkdfguard.abstractions._errors import (
    AuthenticationTagMismatchError,
    CryptographicError,
    EncryptedFormatError,
    EncryptionLimitReachedError,
    InvalidKeyFileError,
    KeyNotFoundError,
    ObjectClosedError,
    PlatformNotSupportedError,
)
from hkdfguard.abstractions._interfaces import (
    CryptoProvider,
    CryptoProviderFactory,
    DataEncryptionKey,
    DataProtector,
    EncryptedFormatProvider,
    KeyRing,
    KeyTrackingValue,
    PipelineDataProtector,
    PipelineValueEncryptor,
    ProtectedCache,
    ProtectedReadOnlyCache,
    SecretPipelineWriter,
    VersionedKey,
)
from hkdfguard.abstractions._json_reader import JsonReader, JsonToken, MalformedJsonError
from hkdfguard.abstractions._protected_cache_base import ProtectedCacheBase
from hkdfguard.abstractions._rules import (
    KeyVersions,
    ProtectedConfigurationPurpose,
    ServiceNames,
    ascii_upper,
)
from hkdfguard.abstractions._streams import AsyncBinaryDestination, BinaryDestination

__all__ = [
    "AeadAlgorithm",
    "AeadValue",
    "ArrayUtility",
    "AsyncBinaryDestination",
    "AuthenticationTagMismatchError",
    "BinaryDestination",
    "CryptoProvider",
    "CryptoProviderFactory",
    "CryptographicError",
    "DataEncryptionKey",
    "DataProtector",
    "EncryptedFormatError",
    "EncryptedFormatProvider",
    "EncryptionLimitReachedError",
    "EphemeralKeyStorage",
    "InvalidKeyFileError",
    "JsonReader",
    "JsonToken",
    "KeyNotFoundError",
    "KeyRing",
    "KeyTrackingValue",
    "KeyVersions",
    "MalformedJsonError",
    "ObjectClosedError",
    "PipelineDataProtector",
    "PipelineValueEncryptor",
    "PlatformNotSupportedError",
    "ProtectedCache",
    "ProtectedCacheBase",
    "ProtectedConfigurationPurpose",
    "ProtectedReadOnlyCache",
    "SecretPipelineWriter",
    "ServiceNames",
    "Utf8",
    "VersionedKey",
    "WritableBuffer",
    "ascii_upper",
]
