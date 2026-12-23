"""Turns a native status into the exception native-integration-v1 §11 gives it."""

from __future__ import annotations

import errno
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Final

from hkdfguard.abstractions import (
    AeadAlgorithm,
    AuthenticationTagMismatchError,
    CryptographicError,
    EncryptionLimitReachedError,
    InvalidKeyFileError,
    PlatformNotSupportedError,
)
from hkdfguard.native._aead import NativeAead
from hkdfguard.native.interop import NativeStatus


@dataclass(frozen=True, slots=True)
class NativeKeyIdentity:
    """What every message names: the service, and the key file, "native ephemeral key", or the
    protected-secret file and its secret's name."""

    service_name: str
    key_file_path: str | None
    algorithm: AeadAlgorithm | None
    secret_name: str | None = None

    @staticmethod
    def for_secret(service_name: str, path: str, secret_name: str) -> NativeKeyIdentity:
        """A protected-secret file (``hkdfguard protect``): it has no algorithm."""
        return NativeKeyIdentity(service_name, path, None, secret_name)

    def __str__(self) -> str:
        if self.secret_name is not None:
            return f"Protected-secret file '{self.key_file_path}' (secret '{self.secret_name}') of service '{self.service_name}'"
        if self.key_file_path is None:
            return f"The native ephemeral key of service '{self.service_name}'"
        return f"Key file '{self.key_file_path}' of service '{self.service_name}'"

    @property
    def algorithm_name(self) -> str:
        return "no algorithm" if self.algorithm is None else self.algorithm.name


class Phase(Enum):
    OPEN = "open"
    """open_key_file or create_native_ephemeral: the session-opening probe."""
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"


OUTSIDE_ROOTS_ADVICE: Final = (
    "The file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy.")
"""Which folders are allowed differs by platform; the library's description, in the detail that
follows, names this platform's setting and defaults."""

WINDOWS_WORKING_SET_ADVICE: Final = (
    " On Windows this usually means the process's minimum working set is too small for the sessions it holds: before the first "
    "session, call hkdfguard.native.interop.NativeSessionMemory.reserve(sessions) with the sessions the process holds at once "
    "(SessionMaxSessions plus the native ephemeral keys held), which raises it by 4 KiB plus 28 KiB per session.")
"""What fixes MEMORY_PROTECTION_FAILED on Windows when SessionUseVbsEnclave is not set: the library
locks 28 KiB per session (4 KiB more once per process) with VirtualLock, which the process's
minimum working set limits, and leaves raising it to the host - NativeSessionMemory.reserve."""


def policy_setting(linux: str, macos: str, windows: str | None = None, platform: str = sys.platform) -> str:
    """A native policy setting as this platform's policy spells it: Linux's policy.toml, the macOS
    policy, or the Windows HKLM\\Software\\Policies\\HkdfGuard values (where they differ from macOS')."""
    if platform.startswith("linux"):
        return linux
    if platform == "win32":
        return windows if windows is not None else macos
    return macos


def detail(status: NativeStatus, native: NativeAead) -> str:
    """The library's description of ``status``, and its name and number. A failing description is
    left out rather than raised."""
    try:
        description = native.describe(status)
    except Exception:  # a message must never fail to be built
        description = None
    code = f"(native status {status.name}, {int(status)})"
    return code if description is None else f"{description} {code}"


def map_status(status: NativeStatus, phase: Phase, key: NativeKeyIdentity, native: NativeAead,  # noqa: PLR0911, PLR0912 - one row per §11 status
               platform: str = sys.platform) -> Exception:
    """The exception §11 gives ``status`` in ``phase``. Every message names the service and the key,
    and adds the library's own description. No message carries plaintext, AAD, a value, a payload or
    a secret."""
    opening = phase is Phase.OPEN
    info = detail(status, native)
    file = "key file" if key.secret_name is None else "protected-secret file"

    def file_error(error: Exception) -> Exception:
        # A file status during an operation comes from a reopen: wrapped, so code that catches
        # CryptographicError around encrypt keeps working.
        if opening:
            return error
        wrapped = CryptographicError(f"{key} could not be reopened. {error}")
        wrapped.__cause__ = error
        return wrapped

    match status:
        case NativeStatus.FILE_NOT_FOUND:
            # errno, strerror and filename, as the os module raises it.
            return file_error(FileNotFoundError(errno.ENOENT, f"{key}: the {file} was not found. {info}", key.key_file_path))
        case NativeStatus.FILE_ACCESS_DENIED | NativeStatus.FILE_UNTRUSTED:
            return file_error(PermissionError(f"{key}: the {file} was refused. {info}"))
        case NativeStatus.FILE_OUTSIDE_ROOTS:
            return file_error(PermissionError(f"{key}: {OUTSIDE_ROOTS_ADVICE} {info}"))
        case NativeStatus.FILE_TOO_SHORT | NativeStatus.FILE_TOO_LONG | NativeStatus.FILE_PLAINTEXT_KEY | NativeStatus.FILE_MALFORMED:
            return file_error(InvalidKeyFileError(f"{key}: the {file} is not a valid {file}. {info}"))
        case NativeStatus.FILE_IO:
            return file_error(OSError(f"{key}: the {file} could not be read. {info}"))

        case NativeStatus.SESSION_SUSPENDED:
            return CryptographicError(
                f"Key access is suspended: the native library could not refresh {key} and its policy fails closed; see the native audit log. {info}")
        case NativeStatus.SESSION_LIMIT_REACHED:
            limit = (policy_setting("[session] max_wrapped_sessions", "SessionMaxWrappedSessions", platform=platform)
                     if key.key_file_path is None
                     else policy_setting("[session] max_sessions", "SessionMaxSessions", platform=platform))
            return CryptographicError(f"{key}: the native policy's {limit} is reached, so no session could be opened for it. {info}")
        case NativeStatus.ENCRYPTION_LIMIT_REACHED:
            return EncryptionLimitReachedError(f"{key} has reached its encryption limit; values under it still decrypt. {info}")
        case NativeStatus.KEY_ROTATION_REQUIRED:
            setting = policy_setting("[payloads] encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds", platform=platform)
            return EncryptionLimitReachedError(f"{key} has passed the native policy's {setting} and no longer encrypts; values under it still decrypt. {info}")
        case NativeStatus.PAYLOAD_EXPIRED:
            setting = policy_setting("[payloads] max_age_seconds", "PayloadMaxAgeSeconds", platform=platform)
            return CryptographicError(f"{key} has passed the native policy's {setting}, or its DEK is dated in the future. {info}")

        case NativeStatus.ALGORITHM_UNSUPPORTED:
            message = f"{key}: the native library can't use {key.algorithm_name}. {info}"
            return PlatformNotSupportedError(message) if opening else CryptographicError(message)
        case NativeStatus.CIPHERTEXT_MALFORMED:
            return CryptographicError(f"{key}: the native library refused a value as malformed; this is a bug. {info}")
        case NativeStatus.CIPHERTEXT_AUTH_FAILED:
            return AuthenticationTagMismatchError(
                f"{key}: the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's "
                f"({key.algorithm_name}).")

        case NativeStatus.PAYLOAD_AUTH_FAILED:
            return CryptographicError(f"{key}: the wrapped DEK failed authentication under the service's KEK. {info}")
        case NativeStatus.PAYLOAD_MALFORMED | NativeStatus.PAYLOAD_UNSUPPORTED | NativeStatus.KEK_FINGERPRINT_MISMATCH:
            return CryptographicError(f"{key}: the native library refused the wrapped DEK. {info}")
        case NativeStatus.KEK_NOT_FOUND:
            return CryptographicError(f"{key}: no KEK is provisioned for service '{key.service_name}' (hkdfguard provision). {info}")
        case NativeStatus.KEK_ACCESS_DENIED:
            return CryptographicError(f"{key}: this identity may not use the KEK of service '{key.service_name}'. {info}")
        case NativeStatus.MEMORY_PROTECTION_FAILED:
            settings = policy_setting("require_locked_memory / use_secretmem", "SessionRequireLockedMemory",
                                      "SessionRequireLockedMemory / SessionUseVbsEnclave", platform=platform)
            advice = WINDOWS_WORKING_SET_ADVICE if platform == "win32" else ""
            return CryptographicError(f"{key}: the native library could not protect the key's memory, as the policy's {settings} demand.{advice} {info}")

        case NativeStatus.NOT_SUPPORTED:
            return PlatformNotSupportedError(f"{key}: the installed native library lacks the functions this needs. {info}")
        case NativeStatus.INVALID_ARGUMENT | NativeStatus.BUFFER_TOO_SMALL:
            return CryptographicError(f"{key}: the native library refused the call's arguments; this is a bug in the binding. {info}")
        case _:
            return CryptographicError(f"{key}: the native library failed. {info}")


def map_secret(status: NativeStatus, secret: NativeKeyIdentity, native: NativeAead, platform: str = sys.platform) -> Exception:
    """The exception §11's "secret" column gives ``status`` from NativeSecretSource: a failed unwrap
    says what usually causes it; every other status maps as an open does, file errors unwrapped."""
    if status == NativeStatus.PAYLOAD_AUTH_FAILED:
        return CryptographicError(
            f"{secret}: the secret could not be unwrapped - wrong service or secret name, or the file was altered. {detail(status, native)}")
    return map_status(status, Phase.OPEN, secret, native, platform)
