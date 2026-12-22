"""Every status the native library returns, and what each means on each platform."""

from __future__ import annotations

import sys
from enum import IntEnum
from typing import Final


class NativeStatus(IntEnum):
    """Every HKDFGUARD_OK / HKDFGUARD_ERR_* code, by the shared header's numbers, which every
    platform's library uses number for number; plus :attr:`NOT_SUPPORTED`, which is this port's own.
    A platform band (-64.., -80.., -96..) refines one of the common codes."""

    OK = 0
    """HKDFGUARD_OK."""

    # General (-1..-7)
    INVALID_ARGUMENT = -1
    BUFFER_TOO_SMALL = -2
    PROVIDER_UNAVAILABLE = -3
    PROVIDER_ERROR = -4
    CRYPTO_ERROR = -5
    INTERNAL_ERROR = -6

    # Service name and policy (-8..-9)
    INVALID_SERVICE_NAME = -8
    POLICY_INVALID = -9

    # Wrapped payload (-10..-15)
    PAYLOAD_MALFORMED = -10
    PAYLOAD_AUTH_FAILED = -11
    PAYLOAD_UNSUPPORTED = -12
    PAYLOAD_VERSION_REFUSED = -13
    """Windows only: a payload version this host's policy doesn't use."""

    # KEK and process (-16..-31)
    KEK_FINGERPRINT_MISMATCH = -16
    KEK_NOT_FOUND = -17
    KEK_ACCESS_DENIED = -18
    KEK_INVALID = -19
    PROCESS_HARDENING_FAILED = -20

    # Key file (-32..-40)
    FILE_NOT_FOUND = -32
    FILE_ACCESS_DENIED = -33
    FILE_IO = -34
    FILE_TOO_SHORT = -35
    FILE_TOO_LONG = -36
    FILE_PLAINTEXT_KEY = -37
    FILE_MALFORMED = -38
    FILE_UNTRUSTED = -39
    FILE_OUTSIDE_ROOTS = -40
    """The file's folder, every symlink resolved, is not beneath a folder the native policy allows key
    files in, so the library did not open it. Linux: ``[key_files] roots``, by default
    /etc/hkdfguard/keys and /var/lib/hkdfguard/keys. macOS: ``KeyFileRoots``, by default
    /Library/Application Support/HkdfGuard/keys, plus ~/.hkdfguard when no policy is installed.
    Windows: ``KeyRootPaths``, by default %SystemDrive%\\HkdfGuardKeys."""

    # Platform refinements
    WIN_GROUP_INVALID = -64
    LINUX_GROUP_INVALID = -80
    MAC_ACCESS_CONTROL_CREATION_FAILED = -96
    MAC_KEY_GENERATION_FAILED = -97
    MAC_KEYCHAIN_WRITE_FAILED = -98
    MAC_KEK_VERIFICATION_FAILED = -99
    MAC_KEYCHAIN_READ_FAILED = -100

    # Encrypt and decrypt sessions (-112..-127)
    SESSION_SUSPENDED = -112
    SESSION_LIMIT_REACHED = -113
    ENCRYPTION_LIMIT_REACHED = -114
    ALGORITHM_UNSUPPORTED = -115
    CIPHERTEXT_MALFORMED = -116
    CIPHERTEXT_AUTH_FAILED = -117
    MEMORY_PROTECTION_FAILED = -118
    KEY_ROTATION_REQUIRED = -119
    PAYLOAD_EXPIRED = -120

    # Envelope delivery (-128..-143): reason codes of the command-line tool; no function returns them.
    DELIVERY_UNSUPPORTED = -128
    DELIVERY_KEY_NOT_FOUND = -129
    ENVELOPE_MALFORMED = -130
    ENVELOPE_WRONG_SERVICE = -131
    ENVELOPE_WRONG_DELIVERY_KEY = -132
    ENVELOPE_SIGNER_UNTRUSTED = -133
    ENVELOPE_SIGNATURE_INVALID = -134
    ENVELOPE_EXPIRED = -135
    ENVELOPE_REPLAYED = -136
    ENVELOPE_AUTH_FAILED = -137
    SIGNED_DELIVERY_REQUIRED = -138

    NOT_SUPPORTED = -(2**31)
    """This port's own: the loaded library lacks the function group a call needs. Returned without
    calling native code."""

    @classmethod
    def _missing_(cls, value: object) -> NativeStatus | None:
        """A code no member names - a newer library's - keeps its number as a pseudo-member, so a
        status is never lost; :func:`describe_status` has nothing to say about it."""
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        member = int.__new__(cls, value)
        member._name_ = f"UNKNOWN_{value}"
        member._value_ = value
        return member


_S = NativeStatus

_COMMON: Final[dict[int, str]] = {
    _S.INVALID_ARGUMENT: "invalid argument: a null pointer, a bad length, a negative buffer capacity, an overlapping output, or a bad path",
    _S.BUFFER_TOO_SMALL: "the output buffer is too small for the result",
    _S.PROVIDER_UNAVAILABLE: "no key storage provider could be used at all",
    _S.PROVIDER_ERROR: "the KEK provider or key could not be opened or created",
    _S.CRYPTO_ERROR: "a cryptographic operation failed for a reason other than authentication",
    _S.INTERNAL_ERROR: "an unexpected internal failure in the native library",
    _S.INVALID_SERVICE_NAME: "the service name is null, empty, too long, or has a character other than an ASCII letter, digit or '.'",
    _S.POLICY_INVALID: "the machine's HkdfGuard policy is invalid",
    _S.PAYLOAD_MALFORMED: "the wrapped payload is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change "
                          "must be wrapped again",
    _S.PAYLOAD_AUTH_FAILED: "authentication failed: the wrapped payload was altered, or wrapped for another service or secret name",
    _S.PAYLOAD_UNSUPPORTED: "the wrapped payload's version or suite is not one this native library understands",
    _S.PAYLOAD_VERSION_REFUSED: "the wrapped payload's version is one this native library understands, but this host's policy does not use",
    _S.KEK_FINGERPRINT_MISMATCH: "the payload was wrapped under a different KEK than this service's current one",
    _S.KEK_NOT_FOUND: "no KEK is provisioned for this service; run hkdfguard provision",
    _S.KEK_ACCESS_DENIED: "the KEK exists, but this account is not authorized to use it",
    _S.KEK_INVALID: "the existing KEK is unusable as found",
    _S.PROCESS_HARDENING_FAILED: "process hardening failed",
    _S.FILE_NOT_FOUND: "the file, or a folder in its path, does not exist",
    _S.FILE_ACCESS_DENIED: "this account may not read the file",
    _S.FILE_IO: "the file is not a regular file, is in use by a writer, or could not be read",
    _S.FILE_TOO_SHORT: "the file is shorter than a wrapped key; one written by an hkdfguard build before 0.9.4's payload change "
                       "(8 bytes shorter) must be wrapped again",
    _S.FILE_TOO_LONG: "the file is longer than a wrapped key",
    _S.FILE_PLAINTEXT_KEY: "the key file holds what looks like an UNWRAPPED key (32 raw bytes, optionally followed by one line ending "
                           "(LF or CRLF), or its hex or base64): treat it as a key exposure",
    _S.FILE_MALFORMED: "the file is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be "
                       "wrapped again",
    _S.FILE_UNTRUSTED: "the file's path is not trusted: a file or folder another account could replace",
    _S.FILE_OUTSIDE_ROOTS: "the file is not beneath a folder the native policy allows key files in, so it was not opened; move it beneath "
                           "one, or add its folder to the policy",
    _S.WIN_GROUP_INVALID: r"an HKLM\Software\Policies\HkdfGuard\KeyUseGroups or DeployerGroups entry is unresolvable, not a group, "
                          "not host-local, or over-broad",
    _S.LINUX_GROUP_INVALID: "a deployer group (deployer_groups in the policy, or hkdfguard-deployers) doesn't exist, is over-broad, or "
                            "can't be looked up; every key-file read fails until it is fixed",
    _S.MAC_ACCESS_CONTROL_CREATION_FAILED: "the access policy for a new KEK could not be created",
    _S.MAC_KEY_GENERATION_FAILED: "the Secure Enclave refused to generate a key",
    _S.MAC_KEYCHAIN_WRITE_FAILED: "the new KEK could not be stored in the keychain",
    _S.MAC_KEK_VERIFICATION_FAILED: "the new KEK could not be reloaded after it was stored",
    _S.MAC_KEYCHAIN_READ_FAILED: "the keychain could not be read",
    _S.SESSION_SUSPENDED: "key access is suspended: the key's refreshes have failed and its cached keys were wiped; retry later, and see "
                          "the native audit log",
    _S.SESSION_LIMIT_REACHED: "this process already holds the policy's maximum number of sessions (max_sessions for key files, "
                              "max_wrapped_sessions for wrapped keys)",
    _S.ENCRYPTION_LIMIT_REACHED: "this key has reached its encryption limit in this process and must be rotated; decryption still works",
    _S.ALGORITHM_UNSUPPORTED: "the algorithm is not one this native library build supports",
    _S.CIPHERTEXT_MALFORMED: "the value is not strict, padded, standard base64, or is too short to hold a nonce and tag",
    _S.CIPHERTEXT_AUTH_FAILED: "authentication failed: the value was altered or truncated, its AAD differs, or it was encrypted under "
                               "another algorithm or key",
    _S.MEMORY_PROTECTION_FAILED: "key memory could not be locked or isolated, and the policy requires it (require_locked_memory, "
                                 "use_secretmem)",
    _S.KEY_ROTATION_REQUIRED: "the key is older than the policy's encrypt_max_age_seconds: encrypt with a new key; decryption still works",
    _S.PAYLOAD_EXPIRED: "the key is older than the policy's max_age_seconds, or is dated in the future while an age limit is set, and "
                        "can't be used",
    _S.DELIVERY_UNSUPPORTED: "this build cannot do envelope delivery",
    _S.DELIVERY_KEY_NOT_FOUND: "the service has no delivery key",
    _S.ENVELOPE_MALFORMED: "not an envelope this version understands",
    _S.ENVELOPE_WRONG_SERVICE: "the envelope was sealed for another service",
    _S.ENVELOPE_WRONG_DELIVERY_KEY: "the envelope was sealed to a key that is not this service's current or previous delivery key",
    _S.ENVELOPE_SIGNER_UNTRUSTED: "the envelope's signer is not pinned for this service",
    _S.ENVELOPE_SIGNATURE_INVALID: "the envelope's signature does not verify",
    _S.ENVELOPE_EXPIRED: "the envelope is expired, not yet valid, or has a lifetime longer than the policy allows",
    _S.ENVELOPE_REPLAYED: "the envelope was already accepted, or is older than one already accepted",
    _S.ENVELOPE_AUTH_FAILED: "the delivered key failed authentication after decapsulation",
    _S.SIGNED_DELIVERY_REQUIRED: "a plaintext key was refused by the policy's require_signed_delivery",
    _S.NOT_SUPPORTED: "the installed native library lacks the functions this call needs: it is older than 0.9.4, or broken; install 0.9.4 "
                      "or later (protected-secret files are Linux only)",
}

_LINUX: Final[dict[int, str]] = {
    _S.PROVIDER_UNAVAILABLE: "no KEK provider could be reached: no usable TPM, PKCS#11 token or external secret under "
                             "/etc/hkdfguard/policy.toml",
    _S.PROVIDER_ERROR: "a KEK provider was reached but failed (policy file, secret file permissions, TPM or token error); the native "
                       "library's log names the reason",
    _S.POLICY_INVALID: "/etc/hkdfguard/policy.toml can't be used: unparsable, an invalid or contradictory setting, insecure ownership or "
                       "permissions, or a provider this build lacks",
    _S.KEK_FINGERPRINT_MISMATCH: "the payload was wrapped under a different KEK than this service's current one: another service, or the "
                                 "KEK or TPM derivation secret has changed",
    _S.PROCESS_HARDENING_FAILED: "process hardening failed: core dumps or ptrace access could not be disabled",
    _S.FILE_OUTSIDE_ROOTS: "the file is not beneath a folder the native policy allows key files in ([key_files] roots; by default "
                           "/etc/hkdfguard/keys and /var/lib/hkdfguard/keys), so it was not opened; move it there, or list its folder in "
                           "the policy",
}

_WINDOWS: Final[dict[int, str]] = {
    _S.PROVIDER_UNAVAILABLE: "payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an "
                             "existing TPM KEK, rules out the software key store (event 2008 names the reason); set "
                             r"HKLM\Software\Policies\HkdfGuard\ClassicalMode to 1 to keep using version 1",
    _S.PROVIDER_ERROR: "the KEK's key storage provider (Platform Crypto Provider or Software KSP) could not open or create the key",
    _S.POLICY_INVALID: r"a machine policy value under HKLM\Software\Policies\HkdfGuard is invalid",
    _S.PAYLOAD_VERSION_REFUSED: "the wrapped payload is the other payload version from the one "
                                r"HKLM\Software\Policies\HkdfGuard\ClassicalMode selects (absent or 0: version 2; 1: version 1); a host "
                                "unwraps only its own version",
    _S.KEK_NOT_FOUND: "no KEK is provisioned for this service; run hkdfguard provision from an elevated prompt",
    _S.KEK_ACCESS_DENIED: "the KEK exists, but this account is not authorized to use it (or, for a new KEK, the process is not "
                          "elevated); add it to the HkdfGuardUsers group or a KeyUseGroups group",
    _S.KEK_INVALID: "the existing KEK's ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal",
    _S.PROCESS_HARDENING_FAILED: "process hardening failed: the crash-report heap exclusion or the process and thread access lists could "
                                 "not be set, or (with REQUIRE_PROTECTED_SIGNATURE) the process could not be closed to its own user",
    _S.FILE_UNTRUSTED: "the file's path is not trusted: it passes through a link, junction or other reparse point, spells a folder with "
                       "its 8.3 short name, or is not on a local fixed drive; or the file or a folder above it is owned by, or lets "
                       "another account change, replace or (below the drive root) create entries in it - only SYSTEM, Administrators, "
                       "TrustedInstaller and, by SecurityModel, a direct member of a deployer group (production) or this account "
                       "(developer) may; or, under the production model, the file inherits its ACL instead of carrying its own "
                       "protected one, as wrap writes it",
    _S.FILE_OUTSIDE_ROOTS: "the file is not beneath a folder the native policy allows key files in (KeyRootPaths under "
                           r"HKLM\Software\Policies\HkdfGuard; by default %SystemDrive%\HkdfGuardKeys), so it was not opened; move it "
                           "there, or list its folder in the policy",
    _S.SESSION_LIMIT_REACHED: "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, "
                              "SessionMaxWrappedSessions for wrapped keys)",
    _S.ALGORITHM_UNSUPPORTED: "the algorithm is not one this native library can use here: ChaCha20-Poly1305 needs CNG's "
                              "ChaCha20-Poly1305 provider, which Windows 10 lacks",
    _S.MEMORY_PROTECTION_FAILED: "key memory could not be locked or put in a VBS enclave, and the policy requires it "
                                 "(SessionRequireLockedMemory, SessionUseVbsEnclave)",
    _S.KEY_ROTATION_REQUIRED: "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still "
                              "works",
    _S.PAYLOAD_EXPIRED: "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, "
                        "and can't be used",
}

_MACOS: Final[dict[int, str]] = {
    _S.PROVIDER_UNAVAILABLE: "this Mac has no Secure Enclave",
    _S.PAYLOAD_AUTH_FAILED: "authentication failed: the payload was altered, or wrapped for another service or secret name under this KEK",
    _S.PAYLOAD_UNSUPPORTED: "the wrapped payload's suite is one this native library doesn't implement, or one this Mac's policy refuses "
                            "(RequirePostQuantum refuses a P-256 payload); check the KEK suite settings in the HkdfGuard policy",
    _S.KEK_NOT_FOUND: "no KEK is provisioned for this service in this keychain mode; run hkdfguard provision",
    _S.KEK_ACCESS_DENIED: "the keychain denied access: it is locked, there is no session to prompt in, or this process isn't allowed",
    _S.KEK_INVALID: "the keychain item for this service can't be reconstructed into a key",
    _S.PROCESS_HARDENING_FAILED: "process hardening failed: core dumps or debugger attachment could not be denied, or (with "
                                 "REQUIRE_PROTECTED_SIGNATURE) the host executable's code signature still allows it - it needs the Hardened "
                                 "Runtime, without get-task-allow or DYLD_* entitlements",
    _S.FILE_OUTSIDE_ROOTS: "the file is not beneath a folder the native policy allows key files in (KeyFileRoots; by default "
                           "/Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard when no policy is installed), so it was not "
                           "opened; move it there, or list its folder in the policy",
    _S.SESSION_LIMIT_REACHED: "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, "
                              "SessionMaxWrappedSessions for wrapped keys)",
    _S.MEMORY_PROTECTION_FAILED: "key memory could not be locked, and the policy requires it (SessionRequireLockedMemory)",
    _S.KEY_ROTATION_REQUIRED: "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still "
                              "works",
    _S.PAYLOAD_EXPIRED: "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, "
                        "and can't be used",
}


def _platform_descriptions(platform: str) -> dict[int, str]:
    if platform == "win32":
        return _WINDOWS
    if platform.startswith("linux"):
        return _LINUX
    if platform == "darwin":
        return _MACOS
    return {}


def describe_status(status: int, platform: str = sys.platform) -> str | None:
    """What a non-OK status means, for error messages, on ``platform`` (a ``sys.platform`` value):
    the platform's own text where it adds what to do about a code there (which group grants access
    to a KEK, where the policy lives), otherwise the meaning every platform shares - or ``None`` for
    an unknown code."""
    if isinstance(status, bool):
        return None
    return _platform_descriptions(platform).get(status) or _COMMON.get(status)
