"""NativeStatus against the shared native header, and what each status is said to mean on each platform."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from hkdfguard.native.interop import NativeStatus, describe_status
from hkdfguard.native.interop._linux import LinuxNativeLibrary
from hkdfguard.native.interop._macos import MacOsNativeLibrary
from hkdfguard.native.interop._native import OK, AbstractNativeLibrary
from hkdfguard.native.interop._windows import WindowsNativeLibrary

HEADER_STATUS_CODES = {
    "OK": 0,
    "INVALID_ARGUMENT": -1, "BUFFER_TOO_SMALL": -2, "PROVIDER_UNAVAILABLE": -3, "PROVIDER_ERROR": -4, "CRYPTO_ERROR": -5,
    "INTERNAL_ERROR": -6, "INVALID_SERVICE_NAME": -8, "POLICY_INVALID": -9,
    "PAYLOAD_MALFORMED": -10, "PAYLOAD_AUTH_FAILED": -11, "PAYLOAD_UNSUPPORTED": -12, "PAYLOAD_VERSION_REFUSED": -13,
    "KEK_FINGERPRINT_MISMATCH": -16, "KEK_NOT_FOUND": -17, "KEK_ACCESS_DENIED": -18, "KEK_INVALID": -19, "PROCESS_HARDENING_FAILED": -20,
    "FILE_NOT_FOUND": -32, "FILE_ACCESS_DENIED": -33, "FILE_IO": -34, "FILE_TOO_SHORT": -35, "FILE_TOO_LONG": -36,
    "FILE_PLAINTEXT_KEY": -37, "FILE_MALFORMED": -38, "FILE_UNTRUSTED": -39, "FILE_OUTSIDE_ROOTS": -40,
    "WIN_GROUP_INVALID": -64, "LINUX_GROUP_INVALID": -80,
    "MAC_ACCESS_CONTROL_CREATION_FAILED": -96, "MAC_KEY_GENERATION_FAILED": -97, "MAC_KEYCHAIN_WRITE_FAILED": -98,
    "MAC_KEK_VERIFICATION_FAILED": -99, "MAC_KEYCHAIN_READ_FAILED": -100,
    "SESSION_SUSPENDED": -112, "SESSION_LIMIT_REACHED": -113, "ENCRYPTION_LIMIT_REACHED": -114, "ALGORITHM_UNSUPPORTED": -115,
    "CIPHERTEXT_MALFORMED": -116, "CIPHERTEXT_AUTH_FAILED": -117, "MEMORY_PROTECTION_FAILED": -118, "KEY_ROTATION_REQUIRED": -119,
    "PAYLOAD_EXPIRED": -120,
    "DELIVERY_UNSUPPORTED": -128, "DELIVERY_KEY_NOT_FOUND": -129, "ENVELOPE_MALFORMED": -130, "ENVELOPE_WRONG_SERVICE": -131,
    "ENVELOPE_WRONG_DELIVERY_KEY": -132, "ENVELOPE_SIGNER_UNTRUSTED": -133, "ENVELOPE_SIGNATURE_INVALID": -134, "ENVELOPE_EXPIRED": -135,
    "ENVELOPE_REPLAYED": -136, "ENVELOPE_AUTH_FAILED": -137, "SIGNED_DELIVERY_REQUIRED": -138,
}
"""Every status code, exactly as every platform's hkdfguard.h defines it."""

RESERVED_STATUS_CODES = [-7, -14, -15, -21, -31, -41, -63, -65, -79, -81, -95, -101, -111, -121, -127, -139, -143, 1]

PLATFORMS = ["win32", "linux", "darwin"]

PLATFORM_LIBRARIES: list[Callable[[], AbstractNativeLibrary]] = [WindowsNativeLibrary, LinuxNativeLibrary, MacOsNativeLibrary]


def test_ok_is_zero() -> None:
    assert OK == 0
    assert NativeStatus.OK.value == 0


def test_the_status_codes_match_the_native_header() -> None:
    assert {status.name: status.value for status in NativeStatus if status != NativeStatus.NOT_SUPPORTED} == HEADER_STATUS_CODES


def test_not_supported_is_this_ports_own_and_far_from_every_native_code() -> None:
    assert NativeStatus.NOT_SUPPORTED == -(2**31)
    assert NativeStatus.NOT_SUPPORTED not in HEADER_STATUS_CODES.values()


@pytest.mark.parametrize("platform", PLATFORMS)
def test_every_platform_describes_every_defined_status_and_nothing_else(platform: str) -> None:
    for status in NativeStatus:
        if status != NativeStatus.OK:
            assert describe_status(status, platform), f"{platform}: no description for {status.name}"
    for reserved in [*RESERVED_STATUS_CODES, 0]:
        assert describe_status(reserved, platform) is None, f"{platform} describes status {reserved}"
    assert describe_status(True, platform) is None


@pytest.mark.parametrize("platform", PLATFORMS)
def test_every_platform_says_how_to_provision_a_missing_kek(platform: str) -> None:
    assert "hkdfguard provision" in (describe_status(NativeStatus.KEK_NOT_FOUND, platform) or "")


def test_the_shared_descriptions_match_the_other_ports() -> None:
    assert describe_status(-17, "") == "no KEK is provisioned for this service; run hkdfguard provision"
    assert describe_status(-18, "") == "the KEK exists, but this account is not authorized to use it"
    assert "key exposure" in (describe_status(NativeStatus.FILE_PLAINTEXT_KEY, "") or "")
    assert describe_status(-64, "") == (r"an HKLM\Software\Policies\HkdfGuard\KeyUseGroups or DeployerGroups entry is unresolvable, "
                                        "not a group, not host-local, or over-broad")
    assert describe_status(-40, "") == ("the file is not beneath a folder the native policy allows key files in, so it was not opened; "
                                        "move it beneath one, or add its folder to the policy")


@pytest.mark.parametrize(("platform", "roots"), [
    ("linux", "/etc/hkdfguard/keys and /var/lib/hkdfguard/keys"),
    ("darwin", "/Library/Application Support/HkdfGuard/keys"),
    ("win32", r"%SystemDrive%\HkdfGuardKeys"),
])
def test_a_file_outside_the_roots_names_where_this_platforms_roots_are(platform: str, roots: str) -> None:
    description = describe_status(NativeStatus.FILE_OUTSIDE_ROOTS, platform) or ""
    assert roots in description and "list its folder in the policy" in description


def test_windows_adds_its_own_hints_and_names_the_current_command_line_tool() -> None:
    access_denied = describe_status(NativeStatus.KEK_ACCESS_DENIED, "win32") or ""
    assert "not authorized" in access_denied and "HkdfGuardUsers" in access_denied and "KeyUseGroups" in access_denied
    not_found = describe_status(NativeStatus.KEK_NOT_FOUND, "win32") or ""
    assert "hkdfguard provision" in not_found and "v1-initialize" not in not_found
    assert r"HKLM\Software\Policies\HkdfGuard" in (describe_status(NativeStatus.POLICY_INVALID, "win32") or "")
    assert "ClassicalMode" in (describe_status(NativeStatus.PAYLOAD_VERSION_REFUSED, "win32") or "")
    assert "ClassicalMode" in (describe_status(NativeStatus.PROVIDER_UNAVAILABLE, "win32") or "")
    assert "Windows 10" in (describe_status(NativeStatus.ALGORITHM_UNSUPPORTED, "win32") or "")
    # Codes Windows has nothing to add to fall back to the shared meaning.
    assert describe_status(-37, "win32") == describe_status(-37, "")


def test_linux_adds_its_own_hints() -> None:
    assert "/etc/hkdfguard/policy.toml" in (describe_status(NativeStatus.POLICY_INVALID, "linux") or "")
    assert "different KEK" in (describe_status(NativeStatus.KEK_FINGERPRINT_MISMATCH, "linux") or "")
    assert describe_status(-1, "linux") == describe_status(-1, "")
    assert describe_status(NativeStatus.ENCRYPTION_LIMIT_REACHED, "linux") == describe_status(NativeStatus.ENCRYPTION_LIMIT_REACHED, "")


def test_macos_adds_its_own_hints() -> None:
    assert "keychain" in (describe_status(NativeStatus.KEK_ACCESS_DENIED, "darwin") or "")
    assert "Secure Enclave" in (describe_status(NativeStatus.PROVIDER_UNAVAILABLE, "darwin") or "")
    assert "RequirePostQuantum" in (describe_status(NativeStatus.PAYLOAD_UNSUPPORTED, "darwin") or "")
    assert "PayloadEncryptMaxAgeSeconds" in (describe_status(NativeStatus.KEY_ROTATION_REQUIRED, "darwin") or "")
    assert describe_status(-1, "darwin") == describe_status(-1, "")


def test_the_linux_platform_value_may_carry_a_suffix() -> None:
    assert describe_status(NativeStatus.POLICY_INVALID, "linux2") == describe_status(NativeStatus.POLICY_INVALID, "linux")


@pytest.mark.parametrize(("create", "platform"), list(zip(PLATFORM_LIBRARIES, PLATFORMS, strict=True)))
def test_each_binding_describes_statuses_as_its_platform_does(create: Callable[[], AbstractNativeLibrary], platform: str) -> None:
    library = create()
    for status in NativeStatus:
        assert library.describe_status(status) == describe_status(status, platform)


def test_the_status_table_is_exported_from_the_package() -> None:
    import hkdfguard.native.interop as package

    assert {"NativeStatus", "describe_status", "NativeLibraryNotFoundError", "NativeProcessHardening", "ProcessHardeningOptions"} <= set(package.__all__)
