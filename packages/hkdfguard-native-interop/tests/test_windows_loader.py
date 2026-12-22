"""The Windows loader: its location, image, version and signer rules on simulated inputs (most run
everywhere), and the installed library where there is one."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID
from hkdfguard.native.interop import NativeLibraryNotFoundError, NativeStatus
from hkdfguard.native.interop._native import CpuArchitecture
from hkdfguard.native.interop._windows import (
    VerifiedSigner,
    WindowsNativeLibrary,
    WindowsNativeLibraryLoader,
    windows_subject_name,
)
from hkdfguard_test_support import kek_exists

IS_WINDOWS = sys.platform == "win32"
windows_only = pytest.mark.skipif(not IS_WINDOWS, reason="Windows only.")

UNPROVISIONED_SERVICE = "hkdfguard.integrationtest.unprovisioned"


def windows_library_installed() -> bool:
    return IS_WINDOWS and os.path.isfile(WindowsNativeLibraryLoader.installed_path())


installed_windows_library = pytest.mark.skipif(not windows_library_installed(), reason="The Windows native library is not installed.")


# --- Windows loader: location ---------------------------------------------------------------


def sddl(text: str):  # type: ignore[no-untyped-def]
    from hkdfguard.native.interop import _win32

    return _win32.security_descriptor_from_sddl(text)


USERS = "S-1-5-32-545"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"


@windows_only
def test_installed_path_is_under_program_files() -> None:
    expected = Path(os.environ["PROGRAMFILES"], "HkdfGuard", "v1", "HkdfGuard.dll")
    assert WindowsNativeLibraryLoader.FILE_NAME == "HkdfGuard.dll"
    assert Path(WindowsNativeLibraryLoader.installed_path()) == expected


@windows_only
def test_load_from_a_missing_file_names_the_only_supported_path() -> None:
    missing = str(Path(tempfile.gettempdir(), f"hkdfguard-missing-{uuid.uuid4().hex}", "HkdfGuard.dll"))
    with pytest.raises(NativeLibraryNotFoundError, match=r"never loaded from anywhere else") as error:
        WindowsNativeLibraryLoader.load_from(missing, WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)
    assert missing in str(error.value)


@windows_only
def test_load_from_a_user_writable_folder_is_refused(tmp_path: Path) -> None:
    planted = tmp_path / WindowsNativeLibraryLoader.FILE_NAME
    planted.write_bytes(b"MZ")

    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.load_from(str(planted), WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)


def test_write_attributes_is_a_guarded_right_everywhere_but_the_drive_root() -> None:
    assert WindowsNativeLibraryLoader.GUARDED_RIGHTS & 0x0100  # FILE_WRITE_ATTRIBUTES
    assert not WindowsNativeLibraryLoader.GUARDED_ROOT_RIGHTS & 0x0100
    assert not 0x1200A9 & WindowsNativeLibraryLoader.GUARDED_RIGHTS  # read and execute, as BUILTIN\Users has it


@windows_only
def test_a_trusted_owner_and_read_only_for_everyone_else_passes() -> None:
    WindowsNativeLibraryLoader.verify_trusted_only(sddl(f"O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{TRUSTED_INSTALLER})(A;;0x1200a9;;;BU)"), "test")


@windows_only
@pytest.mark.parametrize("right", ["0x2", "0x4", "0x10", "0x40", "0x100", "0x10000", "WD", "WO", "0x1301bf", "GA", "GW"])
def test_any_write_right_for_an_untrusted_principal_is_refused(right: str) -> None:
    with pytest.raises(PermissionError, match=USERS):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl(f"O:BAD:(A;;{right};;;BU)"), "test")


@windows_only
def test_an_untrusted_missing_or_orphaned_owner_is_refused() -> None:
    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl("O:BUD:(A;;FA;;;SY)"), "test")
    with pytest.raises(PermissionError, match="an unknown principal"):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl("D:(A;;FA;;;SY)"), "test")
    orphan = "S-1-5-21-1-2-3-4242"
    with pytest.raises(PermissionError, match=orphan):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl(f"O:{orphan}D:(A;;FA;;;SY)"), "test")


@windows_only
def test_principals_are_named_by_account_and_sid() -> None:
    with pytest.raises(PermissionError, match=rf"\\.*\({USERS}\)"):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl("O:SYD:(A;;FA;;;BU)"), "test")


@windows_only
def test_no_dacl_at_all_is_refused_and_an_allow_object_ace_fails_closed() -> None:
    with pytest.raises(PermissionError, match="no DACL"):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl("O:SYD:NO_ACCESS_CONTROL"), "test")
    with pytest.raises(PermissionError, match="can't evaluate"):
        WindowsNativeLibraryLoader.verify_trusted_only(sddl("O:SYD:(OA;;FA;bf967aba-0de6-11d0-a285-00aa003049e2;;BU)"), "test")


@windows_only
def test_inherit_only_and_deny_entries_are_ignored() -> None:
    WindowsNativeLibraryLoader.verify_trusted_only(sddl("O:SYD:(D;;FW;;;BU)(A;;FA;;;SY)(A;OICIIO;FA;;;BU)(A;;FR;;;BU)"), "test")


@windows_only
def test_a_default_system_drive_acl_passes_the_root_rule() -> None:
    WindowsNativeLibraryLoader.verify_drive_root(
        sddl("O:SYD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;0x4;;;AU)"), "C:\\")


@windows_only
@pytest.mark.parametrize("right", ["0x40", "WD", "WO", "GA", "FA"])
def test_a_root_right_that_could_rename_a_folder_beneath_is_refused(right: str) -> None:
    with pytest.raises(PermissionError, match=USERS):
        WindowsNativeLibraryLoader.verify_drive_root(sddl(f"O:SYD:(A;OICI;FA;;;SY)(A;;{right};;;BU)"), "C:\\")


@windows_only
@pytest.mark.parametrize("right", ["0x1", "0x4", "GW"])
def test_root_rights_that_only_create_entries_are_allowed(right: str) -> None:
    WindowsNativeLibraryLoader.verify_drive_root(sddl(f"O:SYD:(A;OICI;FA;;;SY)(A;;{right};;;BU)"), "C:\\")
    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.verify_drive_root(sddl("O:BUD:(A;OICI;FA;;;SY)"), "C:\\")


@windows_only
def test_a_junction_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(junction), str(target)], check=True, capture_output=True)

    with pytest.raises(PermissionError, match="symbolic link or junction"):
        WindowsNativeLibraryLoader.verify_not_reparse_point(str(junction))
    WindowsNativeLibraryLoader.verify_not_reparse_point(str(target))


# --- Windows loader: image kind and signer ----------------------------------------------------


@pytest.mark.parametrize(("arch", "machine"), [(CpuArchitecture.X64, 0x8664), (CpuArchitecture.ARM64, 0xAA64), (CpuArchitecture.X86, 0x014C)])
def test_a_dll_for_this_process_architecture_passes(arch: CpuArchitecture, machine: int) -> None:
    WindowsNativeLibraryLoader.verify_image_kind("test", 0x2002, machine, arch)


def test_an_executable_or_a_dll_for_another_architecture_is_refused() -> None:
    with pytest.raises(PermissionError, match="not a DLL"):
        WindowsNativeLibraryLoader.verify_image_kind("test", 0x0002, 0x8664, CpuArchitecture.X64)
    for arch, machine in [(CpuArchitecture.X64, 0xAA64), (CpuArchitecture.ARM64, 0x8664), (CpuArchitecture.X64, 0x014C),
                          (CpuArchitecture.OTHER, 0)]:
        with pytest.raises(PermissionError):
            WindowsNativeLibraryLoader.verify_image_kind("test", 0x2002, machine, arch)


def test_a_file_that_is_not_a_pe_image_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "x.dll"
    path.write_bytes(b"MZ\x90\x00")
    with pytest.raises(PermissionError, match="PE header"):
        WindowsNativeLibraryLoader.verify_image_kind(str(path))


@pytest.mark.parametrize("version", [(0, 9, 4), (0, 9, 5), (0, 10, 0), (1, 0, 0)])
def test_the_minimum_windows_library_version_or_later_passes(version: tuple[int, int, int]) -> None:
    WindowsNativeLibraryLoader.verify_minimum_version("test", version)


@pytest.mark.parametrize("version", [(0, 9, 3), (0, 8, 65535), (0, 0, 0)])
def test_an_older_windows_library_version_is_refused(version: tuple[int, int, int]) -> None:
    with pytest.raises(PermissionError, match="older than the minimum"):
        WindowsNativeLibraryLoader.verify_minimum_version("test", version)


def test_a_windows_library_with_no_version_resource_is_refused() -> None:
    with pytest.raises(PermissionError, match="no readable version resource"):
        WindowsNativeLibraryLoader.verify_minimum_version("test", None)


@windows_only
def test_a_file_with_no_version_resource_reads_as_none(tmp_path: Path) -> None:
    from hkdfguard.native.interop import _win32

    plain = tmp_path / "plain.dll"
    plain.write_bytes(b"MZ not really a PE image")
    assert _win32.file_version(str(plain)) is None


@installed_windows_library
def test_the_installed_library_carries_a_version_of_at_least_the_minimum() -> None:
    from hkdfguard.native.interop import _win32

    path = WindowsNativeLibraryLoader.installed_path()
    version = _win32.file_version(path)
    assert version is not None
    WindowsNativeLibraryLoader.verify_minimum_version(path, version)


VERIFIED_WINDOWS_PATH = "C:\\Program Files\\HkdfGuard\\v1\\HkdfGuard.dll"


@pytest.mark.parametrize("loaded", [
    VERIFIED_WINDOWS_PATH,
    "c:\\program files\\hkdfguard\\v1\\hkdfguard.DLL",
    "\\\\?\\C:\\Program Files\\HkdfGuard\\v1\\HkdfGuard.dll",
])
def test_the_verified_file_itself_passes_as_the_loaded_module_whatever_its_case_or_long_path_prefix(loaded: str) -> None:
    WindowsNativeLibraryLoader.verify_loaded_module(VERIFIED_WINDOWS_PATH, loaded)


@pytest.mark.parametrize("loaded", [
    "C:\\Users\\someone\\AppData\\Local\\Temp\\HkdfGuard.dll",  # the same name, loaded earlier from elsewhere
    "C:\\app\\app.exe.local\\HkdfGuard.dll",  # DLL redirection
    "C:\\Program Files\\HkdfGuard\\v2\\HkdfGuard.dll",
    "\\\\?\\UNC\\server\\share\\HkdfGuard.dll",
])
def test_a_module_mapped_from_any_other_file_is_refused(loaded: str) -> None:
    with pytest.raises(PermissionError, match="Windows loaded") as error:
        WindowsNativeLibraryLoader.verify_loaded_module(VERIFIED_WINDOWS_PATH, loaded)
    assert VERIFIED_WINDOWS_PATH in str(error.value) and loaded in str(error.value)


@installed_windows_library
def test_the_installed_library_is_the_file_windows_mapped() -> None:
    from hkdfguard.native.interop import _win32

    library = WindowsNativeLibraryLoader.load()
    assert _win32.module_file_name(library._handle).casefold() == WindowsNativeLibraryLoader.installed_path().casefold()


ARTIFACT_SIGNING_EKU = "1.3.6.1.4.1.311.97.1.0"
GENUINE_EKUS = [ARTIFACT_SIGNING_EKU, WindowsNativeLibraryLoader.CODE_SIGNING_EKU, WindowsNativeLibraryLoader.EXPECTED_PROFILE_EKU]


def verify_signer(ekus: list[str], subject: str = WindowsNativeLibraryLoader.EXPECTED_PUBLISHER,
                  root: str = WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256) -> None:
    WindowsNativeLibraryLoader.verify_signer_identity("test", subject, ekus, root, WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)


def test_the_pinned_root_profile_and_publisher_pass_in_either_hex_case() -> None:
    verify_signer(GENUINE_EKUS)
    verify_signer(GENUINE_EKUS, root=WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256.lower())


@pytest.mark.parametrize(("ekus", "subject", "root", "message"), [
    (GENUINE_EKUS, WindowsNativeLibraryLoader.EXPECTED_PUBLISHER, "A" * 64, "A" * 64),
    ([WindowsNativeLibraryLoader.CODE_SIGNING_EKU, ARTIFACT_SIGNING_EKU], WindowsNativeLibraryLoader.EXPECTED_PUBLISHER,
     WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256, WindowsNativeLibraryLoader.EXPECTED_PROFILE_EKU),
    ([ARTIFACT_SIGNING_EKU, WindowsNativeLibraryLoader.CODE_SIGNING_EKU, "1.3.6.1.4.1.311.97.1.2.3.4"], WindowsNativeLibraryLoader.EXPECTED_PUBLISHER,
     WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256, WindowsNativeLibraryLoader.EXPECTED_PROFILE_EKU),
    ([ARTIFACT_SIGNING_EKU, WindowsNativeLibraryLoader.EXPECTED_PROFILE_EKU], WindowsNativeLibraryLoader.EXPECTED_PUBLISHER,
     WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256, WindowsNativeLibraryLoader.CODE_SIGNING_EKU),
    ([], WindowsNativeLibraryLoader.EXPECTED_PUBLISHER, WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256, "code signing"),
    (GENUINE_EKUS, "CN=Someone Else", WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256, "not the expected HkdfGuard publisher"),
])
def test_a_signer_failing_any_requirement_is_refused(ekus: list[str], subject: str, root: str, message: str) -> None:
    with pytest.raises(PermissionError) as error:
        verify_signer(ekus, subject, root)
    assert message in str(error.value)


def test_verify_signature_wraps_reader_failures_but_not_refusals_and_applies_the_policy() -> None:
    cause = RuntimeError("no chain")

    def raise_cause(path: str) -> VerifiedSigner:
        raise cause

    with pytest.raises(PermissionError) as error:
        WindowsNativeLibraryLoader.verify_signature("test", WindowsNativeLibraryLoader.EXPECTED_PUBLISHER, raise_cause)
    assert error.value.__cause__ is cause

    refusal = PermissionError("untrusted")

    def refuse(path: str) -> VerifiedSigner:
        raise refusal

    with pytest.raises(PermissionError) as error:
        WindowsNativeLibraryLoader.verify_signature("test", WindowsNativeLibraryLoader.EXPECTED_PUBLISHER, refuse)
    assert error.value is refusal

    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.verify_signature("test", WindowsNativeLibraryLoader.EXPECTED_PUBLISHER,
                                                    lambda p: VerifiedSigner(WindowsNativeLibraryLoader.EXPECTED_PUBLISHER, GENUINE_EKUS, "A" * 64))


def test_subjects_are_formatted_as_windows_formats_them() -> None:
    genuine = x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"), x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "co"),
                         x509.NameAttribute(NameOID.LOCALITY_NAME, "Littleton"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Torin Blair"),
                         x509.NameAttribute(NameOID.COMMON_NAME, "Torin Blair")])
    assert windows_subject_name(genuine) == WindowsNativeLibraryLoader.EXPECTED_PUBLISHER

    special = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme, Inc."), x509.NameAttribute(NameOID.COMMON_NAME, 'Build "Bot"')])
    assert windows_subject_name(special) == 'CN="Build ""Bot""", O="Acme, Inc."'


@windows_only
def test_an_unsigned_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "x.dll"
    path.write_bytes(b"MZ\x90\x00")
    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.verify_signature(str(path), WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)


# --- Against the installed Windows library ---------------------------------------------------


@installed_windows_library
def test_the_installed_library_passes_every_check() -> None:
    path = WindowsNativeLibraryLoader.installed_path()
    signer = WindowsNativeLibraryLoader.read_verified_signer(path)

    assert signer.leaf_subject == WindowsNativeLibraryLoader.EXPECTED_PUBLISHER
    assert signer.root_sha256 == WindowsNativeLibraryLoader.EXPECTED_ROOT_SHA256
    assert {WindowsNativeLibraryLoader.CODE_SIGNING_EKU, WindowsNativeLibraryLoader.EXPECTED_PROFILE_EKU} <= set(signer.leaf_eku_oids)
    WindowsNativeLibraryLoader.verify_location(path)
    WindowsNativeLibraryLoader.verify_image_kind(path)
    assert WindowsNativeLibraryLoader.load() is WindowsNativeLibraryLoader.load()


@installed_windows_library
def test_the_installed_command_line_tool_passes_the_signer_checks_but_is_not_a_dll() -> None:
    tool = str(Path(WindowsNativeLibraryLoader.installed_path()).with_name("hkdfguard.exe"))
    assert os.path.isfile(tool)

    WindowsNativeLibraryLoader.verify_signature(tool, WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)
    with pytest.raises(PermissionError, match="not a DLL"):
        WindowsNativeLibraryLoader.verify_image_kind(tool)


@installed_windows_library
def test_a_valid_signature_from_another_publisher_or_a_tampered_copy_is_refused(tmp_path: Path) -> None:
    path = WindowsNativeLibraryLoader.installed_path()
    with pytest.raises(PermissionError, match="not the expected HkdfGuard publisher"):
        WindowsNativeLibraryLoader.verify_signature(path, "CN=Someone Else")

    data = bytearray(Path(path).read_bytes())
    data[len(data) // 2] ^= 0xFF
    copy = tmp_path / "copy.dll"
    copy.write_bytes(data)
    with pytest.raises(PermissionError):
        WindowsNativeLibraryLoader.verify_signature(str(copy), WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)


@installed_windows_library
def test_the_windows_binding_binds_against_the_installed_library() -> None:
    WindowsNativeLibrary().load()


@installed_windows_library
def test_the_module_windows_mapped_is_the_installed_library() -> None:
    # Worked out independently of the loader: %ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll.
    expected = os.path.join(os.environ["PROGRAMFILES"], "HkdfGuard", "v1", "HkdfGuard.dll")
    library = WindowsNativeLibraryLoader.load()

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    kernel32.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32]
    kernel32.GetModuleFileNameW.restype = ctypes.c_uint32
    buffer = ctypes.create_unicode_buffer(32_767)
    length = kernel32.GetModuleFileNameW(library._handle, buffer, len(buffer))

    assert 0 < length < len(buffer)
    assert buffer.value.lower() == expected.lower()
    assert WindowsNativeLibraryLoader.load()._handle == library._handle


@installed_windows_library
def test_the_installed_library_is_validly_signed_by_the_expected_publisher() -> None:
    WindowsNativeLibraryLoader.verify_signature(WindowsNativeLibraryLoader.installed_path(), WindowsNativeLibraryLoader.EXPECTED_PUBLISHER)


@installed_windows_library
def test_kek_exists_answers_for_an_unprovisioned_service() -> None:
    status, exists = kek_exists(UNPROVISIONED_SERVICE)

    assert not exists
    assert status == NativeStatus.OK or WindowsNativeLibrary().describe_status(status) is not None, f"undescribed status {status}"


def test_the_revocation_pass_refuses_only_a_definite_revocation() -> None:
    path = r"C:\Program Files\HkdfGuard\v1\HkdfGuard.dll"
    with pytest.raises(PermissionError, match="revoked"):
        WindowsNativeLibraryLoader.verify_not_revoked(path, 0x800B010C)  # CERT_E_REVOKED
    with pytest.raises(PermissionError, match="revoked"):
        WindowsNativeLibraryLoader.verify_not_revoked(path, 0x800B010C - (1 << 32))  # as a signed LONG
    for status in (0x80092010, 0x800B0111):  # CRYPT_E_REVOKED, TRUST_E_EXPLICIT_DISTRUST
        with pytest.raises(PermissionError, match="revoked"):
            WindowsNativeLibraryLoader.verify_not_revoked(path, status)
        with pytest.raises(PermissionError, match="revoked"):
            WindowsNativeLibraryLoader.verify_not_revoked(path, status - (1 << 32))
    # Success, offline, no revocation data, revocation status unknown, anything else: the load continues.
    for status in (0, 0x80092013, 0x80092012, 0x800B010E, 0x80096010):
        WindowsNativeLibraryLoader.verify_not_revoked(path, status)
