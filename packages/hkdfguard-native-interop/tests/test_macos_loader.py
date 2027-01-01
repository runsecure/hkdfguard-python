"""The macOS loader's decisions on simulated filesystems: these run everywhere. The system-call layer
against the real filesystem and Security framework is in test_macos_native.py."""

from __future__ import annotations

import errno
import platform
import sys
from dataclasses import replace

import pytest
from hkdfguard.native.interop import NativeLibraryNotFoundError, allow_mac_user_install
from hkdfguard.native.interop._macos import DylibImage, MacOsNativeLibraryLoader
from hkdfguard.native.interop._macos_acl import AclWriteGrant
from hkdfguard.native.interop._native import CpuArchitecture
from hkdfguard.native.interop._unix import UnixFileStatus, UnixFileType
from test_macversion import dylib_command, id_dylib, thin_image, version

# --- macOS loader policy, on simulated filesystems (runs everywhere) --------------------------

ROOT, USER, OTHER_USER, WHEEL, ADMIN, STAFF = 0, 501, 502, 0, 80, 20
HOME = "/Users/dev"


def d(owner: int, group: int, mode: int) -> UnixFileStatus:
    return UnixFileStatus(owner, group, mode, UnixFileType.DIRECTORY)


def f(owner: int, group: int, mode: int) -> UnixFileStatus:
    return UnixFileStatus(owner, group, mode, UnixFileType.REGULAR_FILE)


def system_install() -> dict[str, UnixFileStatus]:
    return {"/": d(ROOT, WHEEL, 0o755), "/Library": d(ROOT, WHEEL, 0o755), "/Library/Application Support": d(ROOT, ADMIN, 0o755),
            "/Library/Application Support/HkdfGuard": d(ROOT, WHEEL, 0o755), "/Library/Application Support/HkdfGuard/v1": d(ROOT, WHEEL, 0o755),
            MacOsNativeLibraryLoader.system_path(): f(ROOT, WHEEL, 0o644)}


def user_install() -> dict[str, UnixFileStatus]:
    return {"/": d(ROOT, WHEEL, 0o755), "/Users": d(ROOT, ADMIN, 0o755), HOME: d(USER, STAFF, 0o755),
            f"{HOME}/.hkdfguard": d(USER, STAFF, 0o700), f"{HOME}/.hkdfguard/v1": d(USER, STAFF, 0o700),
            MacOsNativeLibraryLoader.user_path(HOME): f(USER, STAFF, 0o644)}


def verify_system(fs: dict[str, UnixFileStatus]) -> None:
    MacOsNativeLibraryLoader.verify_location(MacOsNativeLibraryLoader.system_path(), fs.__getitem__, [ROOT])


def verify_user(fs: dict[str, UnixFileStatus]) -> None:
    MacOsNativeLibraryLoader.verify_location(MacOsNativeLibraryLoader.user_path(HOME), fs.__getitem__, [ROOT, USER])


@pytest.mark.parametrize("version", ["13.0", "15.4", "26.0", "14.7.1"])
def test_arm64_on_macos_13_or_later_is_supported(version: str) -> None:
    MacOsNativeLibraryLoader.require_supported_platform(CpuArchitecture.ARM64, version)


def test_x64_and_other_architectures_and_old_macos_are_refused() -> None:
    with pytest.raises(OSError, match="Rosetta"):
        MacOsNativeLibraryLoader.require_supported_platform(CpuArchitecture.X64, "15.0")
    for arch in (CpuArchitecture.X86, CpuArchitecture.ARM, CpuArchitecture.OTHER):
        with pytest.raises(OSError, match=arch.value):
            MacOsNativeLibraryLoader.require_supported_platform(arch, "15.0")
    with pytest.raises(OSError, match=r"macOS 13 or later; this is macOS 12\.7\.6"):
        MacOsNativeLibraryLoader.require_supported_platform(CpuArchitecture.ARM64, "12.7.6")


def test_the_two_locations_are_the_agreed_paths() -> None:
    assert MacOsNativeLibraryLoader.system_path() == "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib"
    assert MacOsNativeLibraryLoader.user_path("/Users/dev") == MacOsNativeLibraryLoader.user_path("/Users/dev/") \
        == "/Users/dev/.hkdfguard/v1/libhkdfguard.dylib"


def test_choose_path_prefers_the_system_install_and_falls_back_only_when_it_is_absent() -> None:
    for allowed in (True, False):
        assert MacOsNativeLibraryLoader.choose_path(lambda p: 0, HOME, allowed).is_system
    user = MacOsNativeLibraryLoader.user_path(HOME)
    for absent in (errno.ENOENT, errno.ENOTDIR):
        choice = MacOsNativeLibraryLoader.choose_path(lambda p, a=absent: 0 if p == user else a, HOME, True)  # type: ignore[misc]
        assert (choice.path, choice.is_system) == (user, False)


@pytest.mark.parametrize("error", [errno.EACCES, 62, errno.EIO])
def test_a_system_install_that_cannot_be_examined_is_refused_without_falling_back(error: int) -> None:
    probed: list[str] = []

    def probe(path: str) -> int:
        probed.append(path)
        return error

    with pytest.raises(PermissionError, match=f"errno {error}"):
        MacOsNativeLibraryLoader.choose_path(probe, HOME, True)
    assert probed == [MacOsNativeLibraryLoader.system_path()]


def test_the_per_user_install_is_refused_unless_it_is_allowed() -> None:
    user = MacOsNativeLibraryLoader.user_path(HOME)
    with pytest.raises(NativeLibraryNotFoundError, match="is not loaded: anything running as this user could replace it") as error:
        MacOsNativeLibraryLoader.choose_path(lambda p: 0 if p == user else errno.ENOENT, HOME, False)
    assert user in str(error.value)
    assert "allow_mac_user_install()" in str(error.value)

    # With no copy there, or none that can be seen, it isn't mentioned as a place to install.
    for missing in (errno.ENOENT, errno.EACCES):
        with pytest.raises(NativeLibraryNotFoundError, match="Install it system-wide") as error:
            MacOsNativeLibraryLoader.choose_path(lambda p, e=missing: e if p == user else errno.ENOENT, HOME, False)  # type: ignore[misc]
        assert user not in str(error.value)


def test_allowing_the_per_user_install_is_refused_once_the_library_is_loaded_without_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_library", object())
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_user_install_allowed", False)
    with pytest.raises(RuntimeError, match="already loaded"):
        allow_mac_user_install()
    assert not MacOsNativeLibraryLoader._user_install_allowed

    monkeypatch.setattr(MacOsNativeLibraryLoader, "_library", None)
    allow_mac_user_install()
    assert MacOsNativeLibraryLoader._user_install_allowed
    # Allowed already, so a call after the load changes nothing and isn't refused.
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_library", object())
    allow_mac_user_install()


@pytest.mark.parametrize("platform_name", ["linux", "win32"])
def test_allowing_the_per_user_install_does_nothing_off_macos(platform_name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", platform_name)
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_user_install_allowed", False)
    allow_mac_user_install()
    assert not MacOsNativeLibraryLoader._user_install_allowed


@pytest.mark.parametrize("home", [HOME, "", "relative/home"])
def test_with_neither_install_usable_both_locations_are_named(home: str) -> None:
    with pytest.raises(NativeLibraryNotFoundError) as error:
        MacOsNativeLibraryLoader.choose_path(lambda p: 0 if not p.startswith("/") else errno.ENOENT, home, True)
    assert MacOsNativeLibraryLoader.system_path() in str(error.value)
    assert ".hkdfguard/v1/libhkdfguard.dylib" in str(error.value)


@pytest.mark.parametrize(("path", "parent"), [("/a/b/c.dylib", "/a/b"), ("/a/b/", "/a"), ("/a", "/"), ("/", None)])
def test_parent_of_walks_up_to_root(path: str, parent: str | None) -> None:
    assert MacOsNativeLibraryLoader.parent_of(path) == parent


def test_standard_installs_pass() -> None:
    verify_system(system_install())
    verify_user(user_install())


def test_ownership_and_write_permission_rules() -> None:
    fs = system_install()
    fs["/Library/Application Support/HkdfGuard/v1"] = d(USER, STAFF, 0o755)
    with pytest.raises(PermissionError, match=r"owned by uid 501.*owned by root\."):
        verify_system(fs)

    fs = user_install()
    fs[MacOsNativeLibraryLoader.user_path(HOME)] = f(OTHER_USER, STAFF, 0o644)
    with pytest.raises(PermissionError, match="root or the current user"):
        verify_user(fs)

    fs = user_install()
    fs[f"{HOME}/.hkdfguard"] = d(USER, STAFF, 0o702)
    with pytest.raises(PermissionError, match="writable by every user"):
        verify_user(fs)

    fs = user_install()
    fs[HOME] = d(USER, STAFF, 0o775)
    with pytest.raises(PermissionError, match="writable by group 20"):
        verify_user(fs)


def test_only_the_shared_system_directories_may_be_admin_writable_and_only_if_sticky() -> None:
    for directory in ("/", "/Library", "/Library/Application Support"):
        fs = system_install()
        fs[directory] = d(ROOT, ADMIN, 0o1775)
        verify_system(fs)
        # Without the sticky bit an administrator could rename the install's folder aside with no password.
        for group in (WHEEL, ADMIN):
            fs[directory] = d(ROOT, group, 0o775)
            with pytest.raises(PermissionError, match=f"'{directory}' is writable by group {group};.*only if sticky.*chmod g-w"):
                verify_system(fs)

    fs = system_install()
    fs["/Library/Application Support"] = d(ROOT, STAFF, 0o1775)
    with pytest.raises(PermissionError):
        verify_system(fs)

    for directory in ("/Library/Application Support/HkdfGuard", "/Library/Application Support/HkdfGuard/v1"):
        for group in (WHEEL, ADMIN):
            fs = system_install()
            fs[directory] = d(ROOT, group, 0o1775)
            with pytest.raises(PermissionError, match=f"'{directory}' is writable by group {group}"):
                verify_system(fs)

    fs = system_install()
    fs[MacOsNativeLibraryLoader.system_path()] = f(ROOT, ADMIN, 0o664)
    with pytest.raises(PermissionError):
        verify_system(fs)

    fs = user_install()
    fs["/Users"] = d(ROOT, ADMIN, 0o775)
    with pytest.raises(PermissionError, match="'/Users' is writable by group 80"):
        verify_user(fs)
    fs["/Users"] = d(ROOT, ADMIN, 0o1775)
    verify_user(fs)
    fs[HOME] = d(ROOT, ADMIN, 0o1775)
    with pytest.raises(PermissionError):
        verify_user(fs)


def test_an_acl_entry_letting_anyone_but_the_installs_owners_write_is_refused() -> None:
    # The mode bits don't show an extended ACL: chmod +a "user:someone allow write" leaves 0755 as it was.
    for path in (MacOsNativeLibraryLoader.system_path(), "/Library/Application Support/HkdfGuard/v1", "/Library"):
        for grant in (AclWriteGrant(False, OTHER_USER), AclWriteGrant(True, STAFF), AclWriteGrant.UNKNOWN):
            fs = system_install()
            fs[path] = replace(fs[path], acl_write_grants=(grant,))
            with pytest.raises(PermissionError, match=f"'{path}' has an access control list entry that lets {grant} change it"):
                verify_system(fs)
    # The user install's owner, but nobody else, may hold one.
    fs = user_install()
    fs[f"{HOME}/.hkdfguard/v1"] = replace(fs[f"{HOME}/.hkdfguard/v1"], acl_write_grants=(AclWriteGrant(False, USER),))
    verify_user(fs)
    fs = system_install()
    fs["/Library/Application Support/HkdfGuard/v1"] = replace(fs["/Library/Application Support/HkdfGuard/v1"],
                                                               acl_write_grants=(AclWriteGrant(False, USER),))
    with pytest.raises(PermissionError, match="uid 501"):
        verify_system(fs)


def test_an_admin_groups_acl_entry_is_refused_even_on_a_sticky_system_directory() -> None:
    # The entry can grant deleting what is in the folder, whatever its sticky bit says.
    for directory in ("/", "/Library", "/Library/Application Support"):
        fs = system_install()
        fs[directory] = replace(d(ROOT, ADMIN, 0o1775), acl_write_grants=(AclWriteGrant(False, ROOT),))
        verify_system(fs)
        for group in (WHEEL, ADMIN):
            fs[directory] = replace(fs[directory], acl_write_grants=(AclWriteGrant(True, group),))
            with pytest.raises(PermissionError, match=f"'{directory}' has an access control list entry that lets group {group} change it"):
                verify_system(fs)
    fs = system_install()
    fs["/Library/Application Support/HkdfGuard"] = replace(fs["/Library/Application Support/HkdfGuard"], acl_write_grants=(AclWriteGrant(True, ADMIN),))
    with pytest.raises(PermissionError, match="group 80"):
        verify_system(fs)


@pytest.mark.parametrize("kind", [UnixFileType.SYMBOLIC_LINK, UnixFileType.DIRECTORY, UnixFileType.OTHER])
def test_the_library_must_be_a_regular_file_and_its_parents_real_directories(kind: UnixFileType) -> None:
    fs = system_install()
    fs[MacOsNativeLibraryLoader.system_path()] = UnixFileStatus(ROOT, WHEEL, 0o644, kind)
    with pytest.raises(PermissionError, match=rf"\(it is a {kind.value}\)"):
        verify_system(fs)

    fs = user_install()
    fs[f"{HOME}/.hkdfguard"] = UnixFileStatus(USER, STAFF, 0o755, UnixFileType.SYMBOLIC_LINK)
    with pytest.raises(PermissionError, match=r"is not a directory \(it is a symbolic link\)"):
        verify_user(fs)


def identified(fs: dict[str, UnixFileStatus]) -> dict[str, UnixFileStatus]:
    # Each path a file of its own (device and inode), last changed at the same moment.
    return {path: replace(status, device=1, inode=number, changed_ns=1_000) for number, (path, status) in enumerate(fs.items(), start=2)}


def test_a_path_that_stayed_the_same_from_the_checks_to_the_load_is_accepted() -> None:
    fs = identified(user_install())
    path = MacOsNativeLibraryLoader.user_path(HOME)
    verified = MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT, USER])
    assert next(iter(verified)) == path and set(verified) == set(fs)

    # The shared folders above the install change for reasons of their own: only which they are counts.
    for shared in ("/", "/Users", HOME):
        fs[shared] = replace(fs[shared], changed_ns=2_000)
    MacOsNativeLibraryLoader.verify_unchanged(verified, MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT, USER]))


def test_a_library_or_folder_replaced_between_the_checks_and_the_load_is_refused() -> None:
    path = MacOsNativeLibraryLoader.user_path(HOME)
    for replaced in (path, f"{HOME}/.hkdfguard/v1", f"{HOME}/.hkdfguard", HOME, "/Users", "/"):
        fs = identified(user_install())
        verified = MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT, USER])
        fs[replaced] = replace(fs[replaced], inode=99)  # another file by the same name
        with pytest.raises(PermissionError, match=rf"'{replaced}' changed while"):
            MacOsNativeLibraryLoader.verify_unchanged(verified, MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT, USER]))


def test_a_library_swapped_and_put_back_between_the_checks_and_the_load_is_refused() -> None:
    # Moved away and back, the genuine file is the same file again - but a rename changed it, and its folder.
    path = MacOsNativeLibraryLoader.system_path()
    for touched in (path, "/Library/Application Support/HkdfGuard/v1", "/Library/Application Support/HkdfGuard"):
        fs = identified(system_install())
        verified = MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT])
        fs[touched] = replace(fs[touched], changed_ns=2_000)
        with pytest.raises(PermissionError, match=rf"'{touched}' changed while"):
            MacOsNativeLibraryLoader.verify_unchanged(verified, MacOsNativeLibraryLoader.verify_location(path, fs.__getitem__, [ROOT]))

    verified = MacOsNativeLibraryLoader.verify_location(path, identified(system_install()).__getitem__, [ROOT])
    with pytest.raises(PermissionError, match="changed while"):
        MacOsNativeLibraryLoader.verify_unchanged(verified, {})


def test_the_code_requirement_pins_the_hkdfguard_team_and_any_failure_is_refused() -> None:
    assert MacOsNativeLibraryLoader.CODE_REQUIREMENT == (
        'identifier "libhkdfguard" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
        ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "MFW3T8R8J3"')
    checked: list[str] = []
    MacOsNativeLibraryLoader.verify_signature("/x.dylib", lambda p, r: checked.append(r) or 0)  # type: ignore[func-returns-value]
    assert checked == [MacOsNativeLibraryLoader.CODE_REQUIREMENT]
    for status in (-67050, -67062):
        with pytest.raises(PermissionError, match=rf"MFW3T8R8J3.*OSStatus {status}"):
            MacOsNativeLibraryLoader.verify_signature("/x.dylib", lambda p, r, s=status: s)  # type: ignore[misc]


@pytest.mark.parametrize("status", [MacOsNativeLibraryLoader.CERTIFICATE_REVOKED, MacOsNativeLibraryLoader.NOTARIZATION_REVOKED,
                                    MacOsNativeLibraryLoader.TRUST_POLICY_CERTIFICATE_REVOKED])
def test_a_definite_revocation_refuses_the_load(status: int) -> None:
    requirements: list[str] = []

    def check(path: str, requirement: str) -> int:
        requirements.append(requirement)
        return status

    with pytest.raises(PermissionError, match=f"revoked \\(OSStatus {status}\\)"):
        MacOsNativeLibraryLoader.verify_not_revoked("/lib.dylib", check)
    assert requirements == [MacOsNativeLibraryLoader.CODE_REQUIREMENT]


@pytest.mark.parametrize("status", [0, -67808, -67062, -2147409622, -1])  # success, offline-style failures, anything else
def test_any_other_revocation_result_lets_the_load_continue(status: int) -> None:
    # An offline host must still start; the first pass already validated the signature.
    MacOsNativeLibraryLoader.verify_not_revoked("/lib.dylib", lambda _path, _requirement: status)


@pytest.mark.parametrize("variable", ["DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
                                      "DYLD_FALLBACK_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH",
                                      "DYLD_IMAGE_SUFFIX", "DYLD_ROOT_PATH", "DYLD_SOMETHING_NEW"])
def test_any_dyld_variable_that_could_change_what_dyld_loads_refuses_the_load(variable: str) -> None:
    with pytest.raises(PermissionError, match=f"{variable} is set"):
        MacOsNativeLibraryLoader.refuse_dyld_variables({"PATH": "/usr/bin", variable: "/opt/lib"})
    # Set but empty is the same as unset.
    MacOsNativeLibraryLoader.refuse_dyld_variables({variable: ""})


def test_dyld_diagnostics_and_other_variables_are_allowed() -> None:
    MacOsNativeLibraryLoader.refuse_dyld_variables({"DYLD_PRINT_LIBRARIES": "1", "DYLD_PRINT_APIS": "1", "LD_LIBRARY_PATH": "/tmp",
                                                    "dyld_library_path": "/tmp", "HOME": "/Users/dev"})


def test_the_dyld_variables_are_refused_before_the_signature_check_loads_a_framework(monkeypatch: pytest.MonkeyPatch) -> None:
    from hkdfguard.native.interop import _macos

    def no_framework(*_: object) -> int:
        raise AssertionError("the signature check ran")

    monkeypatch.setattr(_macos, "_check_code_signature", no_framework)
    monkeypatch.setattr(platform, "mac_ver", lambda: ("15.0", ("", "", ""), "arm64"))
    monkeypatch.setattr(CpuArchitecture, "current", staticmethod(lambda: CpuArchitecture.ARM64))
    monkeypatch.setenv("DYLD_FALLBACK_LIBRARY_PATH", "/tmp")
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_library", None)
    with pytest.raises(PermissionError, match="DYLD_FALLBACK_LIBRARY_PATH is set"):
        MacOsNativeLibraryLoader.load()


@pytest.mark.parametrize("allowed", [False, True])
def test_loading_looks_for_a_per_user_install_only_once_it_is_allowed(allowed: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    from hkdfguard.native.interop import _macos

    seen: list[bool] = []

    def choose(_probe: object, _home: object, user_install_allowed: bool) -> object:
        seen.append(user_install_allowed)
        raise NativeLibraryNotFoundError("stop here")

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "mac_ver", lambda: ("15.0", ("", "", ""), "arm64"))
    monkeypatch.setattr(CpuArchitecture, "current", staticmethod(lambda: CpuArchitecture.ARM64))
    monkeypatch.setattr(_macos, "_account_home", lambda: HOME)
    monkeypatch.setattr(MacOsNativeLibraryLoader, "refuse_dyld_variables", staticmethod(lambda _: None))
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_library", None)
    monkeypatch.setattr(MacOsNativeLibraryLoader, "_user_install_allowed", False)
    monkeypatch.setattr(MacOsNativeLibraryLoader, "choose_path", staticmethod(choose))
    if allowed:
        allow_mac_user_install()
    with pytest.raises(NativeLibraryNotFoundError, match="stop here"):
        MacOsNativeLibraryLoader.load()
    assert seen == [allowed]


# --- Dependencies ----------------------------------------------------------------------------------

LIB_SYSTEM = "/usr/lib/libSystem.B.dylib"
FOUNDATION = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"


def test_every_dependency_must_be_an_absolute_path_in_the_shared_cache() -> None:
    cache = {LIB_SYSTEM, FOUNDATION}
    MacOsNativeLibraryLoader.require_trusted_dependencies("/lib.dylib", [LIB_SYSTEM, FOUNDATION], cache.__contains__)
    for dependency in ("@rpath/libcrypto.dylib", "@loader_path/x.dylib", "@executable_path/x.dylib", "libz.dylib"):
        with pytest.raises(PermissionError, match="finds by searching"):
            MacOsNativeLibraryLoader.require_trusted_dependencies("/lib.dylib", [LIB_SYSTEM, dependency], cache.__contains__)
    with pytest.raises(PermissionError, match="isn't in the system's dyld shared cache"):
        MacOsNativeLibraryLoader.require_trusted_dependencies("/lib.dylib", [LIB_SYSTEM, "/usr/local/lib/libssl.dylib"], cache.__contains__)


def test_the_mapped_image_must_say_what_the_verified_file_did_and_its_dependencies_be_loaded() -> None:
    verified = DylibImage(version(0, 9, 4), (LIB_SYSTEM, FOUNDATION))
    mapped = thin_image(0x0100000C, id_dylib(version(0, 9, 4)), dylib_command(0xC, LIB_SYSTEM), dylib_command(0x80000018, FOUNDATION))
    loaded = {LIB_SYSTEM, FOUNDATION, "/other.dylib"}
    MacOsNativeLibraryLoader.verify_mapped_image("/lib.dylib", verified, mapped, loaded)

    older = thin_image(0x0100000C, id_dylib(version(0, 9, 3)), dylib_command(0xC, LIB_SYSTEM), dylib_command(0x80000018, FOUNDATION))
    fewer = thin_image(0x0100000C, id_dylib(version(0, 9, 4)), dylib_command(0xC, LIB_SYSTEM))
    for other in (older, fewer):
        with pytest.raises(PermissionError, match="not the one verified"):
            MacOsNativeLibraryLoader.verify_mapped_image("/lib.dylib", verified, other, loaded)
    with pytest.raises(PermissionError, match="not the one verified"):
        MacOsNativeLibraryLoader.verify_mapped_image("/lib.dylib", verified, None, loaded)
    with pytest.raises(PermissionError, match="can't be read"):
        MacOsNativeLibraryLoader.verify_mapped_image("/lib.dylib", verified, mapped[:40], loaded)
    with pytest.raises(PermissionError, match=f"depends on '{FOUNDATION}', but dyld loaded no image by that name"):
        MacOsNativeLibraryLoader.verify_mapped_image("/lib.dylib", verified, mapped, {LIB_SYSTEM})


def test_the_loaded_image_must_be_the_verified_file() -> None:
    system = MacOsNativeLibraryLoader.system_path()
    MacOsNativeLibraryLoader.verify_loaded_image(system, system)
    with pytest.raises(PermissionError, match="unloaded"):
        MacOsNativeLibraryLoader.verify_loaded_image(system, "/tmp/decoy/libhkdfguard.dylib")
    with pytest.raises(PermissionError, match=MacOsNativeLibraryLoader.PROBE_EXPORT):
        MacOsNativeLibraryLoader.verify_loaded_image(system, None)
