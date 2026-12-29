"""Which release of the Linux library is accepted, from the version it states, dpkg's record of it or rpm's."""

from __future__ import annotations

import struct
import sys
from collections.abc import Sequence
from pathlib import Path

import pytest
from hkdfguard.native.interop import _linux, _linux_version
from hkdfguard.native.interop._elf import ElfDependencies
from hkdfguard.native.interop._linux import LinuxNativeLibraryLoader
from hkdfguard.native.interop._linux_version import (
    MINIMUM_LIBRARY_VERSION,
    PACKAGE_NAME,
    RPM_PACKAGE_NAMES,
    installed_package_version,
    package_architecture,
    require_package_version,
    require_stated_version,
    rpm_owner_version,
)
from hkdfguard.native.interop._native import CpuArchitecture

LIBRARY = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1"


def dpkg_status(stanza: str) -> bytes:
    """A dpkg status file holding other packages around one stanza."""
    return f"""Package: libc6
Status: install ok installed
Priority: optional
Architecture: amd64
Multi-Arch: same
Version: 2.39-0ubuntu8.4
Description: GNU C Library: Shared libraries
 Contains the standard libraries that are used by nearly all programs on
 the system.
 Package: libhkdfguard1
 Version: 9.9.9

{stanza}

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.3.dfsg-3.1ubuntu2.1
""".encode()


def stanza(status: str, architecture: str, version: str) -> str:
    return (f"Package: libhkdfguard1\nStatus: {status}\nPriority: optional\nSection: libs\nArchitecture: {architecture}\n"
            f"Multi-Arch: same\nVersion: {version}\nDescription: HkdfGuard native KMS library")


def no_note(_: str) -> None:
    """A library too old to state its version."""


def require(status: bytes, *, rpm: str | None = None) -> None:
    LinuxNativeLibraryLoader.require_minimum_version(LIBRARY, LIBRARY, "amd64", no_note, lambda: status, rpm_version=lambda _: rpm)


def test_the_minimum_is_0_9_4() -> None:
    assert MINIMUM_LIBRARY_VERSION == (0, 9, 4)


@pytest.mark.parametrize("version", ["0.9.4", "0.9.4-1", "0.9.4-1ubuntu1~24.04", "1:0.9.4-1", "0.9.4+build.7-1", "0.9.4.1", "0.9.5~rc1"])
def test_releases_from_the_minimum_that_have_no_note_are_accepted(version: str) -> None:
    require(dpkg_status(stanza("install ok installed", "amd64", version)))


@pytest.mark.parametrize("version", ["0.9.5", "0.9.5-1", "0.9.5-1~ubuntu24.04.1", "0.9.10", "0.10.0-1", "1.0.0", "1:0.9.5-1"])
def test_without_a_note_a_package_whose_file_would_have_one_is_refused(version: str) -> None:
    with pytest.raises(PermissionError, match="not that package's") as error:
        require(dpkg_status(stanza("install ok installed", "amd64", version)))
    assert version in str(error.value)
    assert LIBRARY in str(error.value)


@pytest.mark.parametrize("version", ["0.9.4", "0.9.5", "0.9.5-rc.1", "0.9.10", "0.10.0", "1.0.0", "1.0.0-alpha-2", "65535.65535.65535"])
def test_a_stated_version_from_the_minimum_on_is_accepted(version: str) -> None:
    require_stated_version(LIBRARY, version)


@pytest.mark.parametrize("version", ["0.9.3", "0.9.4-rc.1", "0.8.65535", "0.0.0"])
def test_an_older_stated_version_is_refused(version: str) -> None:
    with pytest.raises(PermissionError, match="older than the minimum") as error:
        require_stated_version(LIBRARY, version)
    assert version in str(error.value)
    assert LIBRARY in str(error.value)


@pytest.mark.parametrize("version", ["", "0.9", "0.9.5.1", "v0.9.5", "0.9.5-", "0.9.5~rc1", "0.9.5 ", "0.9.5\n", "0.9.5\0", "1:0.9.5", "+1.0.0",
                                     "1.0.65536", "1..0", "1.0.0-a\nb", "\u0661.0.0"])
def test_a_stated_version_that_cannot_be_read_is_refused(version: str) -> None:
    with pytest.raises(PermissionError, match="can't read"):
        require_stated_version(LIBRARY, version)


def test_the_version_the_library_states_decides_whatever_a_package_records() -> None:
    def unread(*_: object) -> bytes:
        raise AssertionError("a package manager was asked")

    def missing(path: str) -> str | None:
        raise FileNotFoundError(path)

    check = LinuxNativeLibraryLoader.require_minimum_version
    check(LIBRARY, LIBRARY, "amd64", lambda _: "0.9.5", unread, rpm_version=unread)  # type: ignore[arg-type]
    with pytest.raises(PermissionError, match="older than the minimum"):
        check(LIBRARY, LIBRARY, "amd64", lambda _: "0.9.3", unread, rpm_version=unread)  # type: ignore[arg-type]
    with pytest.raises(PermissionError, match="Could not read the version"):
        check(LIBRARY, LIBRARY, "amd64", missing, unread, rpm_version=unread)  # type: ignore[arg-type]


@pytest.mark.parametrize("selection", ["install", "hold", "deinstall", "purge", "unknown"])
def test_an_installed_package_is_accepted_whatever_its_selection(selection: str) -> None:
    require(dpkg_status(stanza(f"{selection} ok installed", "amd64", "0.9.4-1")))
    with pytest.raises(PermissionError, match="older than the minimum"):
        require(dpkg_status(stanza(f"{selection} ok installed", "amd64", "0.9.3-1")))


@pytest.mark.parametrize("version", ["0.9.3", "0.9.3-9", "0.9.2", "0.9.1", "0.9.0", "0.8.65535", "0.0.0", "0.9.4~rc1", "0.9.4~rc1-1", "9:0.9.3-1"])
def test_an_older_package_is_refused(version: str) -> None:
    with pytest.raises(PermissionError, match="older than the minimum") as error:
        require(dpkg_status(stanza("install ok installed", "amd64", version)))
    assert "0.9.4" in str(error.value)
    assert version in str(error.value)
    assert LIBRARY in str(error.value)


@pytest.mark.parametrize("version", ["0.9", "0.9.", "v0.9.2", "0.9.x", "2024.65536.1", "2024.100000.1", ".9.2", "-1", "0..2"])
def test_a_version_that_cannot_be_read_is_refused(version: str) -> None:
    with pytest.raises(PermissionError, match="not one this package can read"):
        require(dpkg_status(stanza("install ok installed", "amd64", version)))


@pytest.mark.parametrize("status", [
    pytest.param(b"", id="no database"),
    pytest.param(dpkg_status("Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0"), id="no such package"),
    pytest.param(dpkg_status(stanza("deinstall ok config-files", "amd64", "1.0.0")), id="removed, configuration left"),
    pytest.param(dpkg_status(stanza("install ok half-installed", "amd64", "1.0.0")), id="half installed"),
    pytest.param(dpkg_status(stanza("install ok unpacked", "amd64", "1.0.0")), id="unpacked only"),
    pytest.param(dpkg_status(stanza("install reinstreq installed", "amd64", "1.0.0")), id="reinstall required"),
    pytest.param(dpkg_status(stanza("ok installed", "amd64", "1.0.0")), id="status missing a field"),
    pytest.param(dpkg_status(stanza("hold ok installed extra", "amd64", "1.0.0")), id="status with extra fields"),
    pytest.param(b"Package: libhkdfguard1\nArchitecture: amd64\nVersion: 1.0.0", id="no status"),
    pytest.param(dpkg_status(stanza("install ok installed", "arm64", "1.0.0")), id="another architecture"),
    pytest.param(dpkg_status("Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64"), id="no version"),
    pytest.param(dpkg_status(stanza("install ok installed", "amd64", "0.9.0") + "\nVersion: 1.0.0"), id="a repeated version field"),
    pytest.param(b"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.39\nDescription: text\n"
                 b" Package: libhkdfguard1\n Status: install ok installed\n Architecture: amd64\n Version: 1.0.0\n", id="only in a description"),
])
def test_a_library_no_package_manager_records_is_refused(status: bytes) -> None:
    with pytest.raises(PermissionError, match="can't be established") as error:
        require(status)
    assert PACKAGE_NAME in str(error.value)
    assert LIBRARY in str(error.value)


def test_the_stanza_for_the_process_architecture_is_read() -> None:
    status = dpkg_status(stanza("install ok installed", "arm64", "0.9.1") + "\n\n" + stanza("install ok installed", "amd64", "0.9.4-1"))
    assert installed_package_version(status, "libhkdfguard1", "amd64") == "0.9.4-1"
    assert installed_package_version(status, "libhkdfguard1", "arm64") == "0.9.1"
    assert installed_package_version(status, "zlib1g", "amd64") == "1:1.3.dfsg-3.1ubuntu2.1"
    assert installed_package_version(status.replace(b"\n", b"\r\n"), "libhkdfguard1", "amd64") == "0.9.4-1"
    for name, architecture in (("", "amd64"), ("libhkdfguard1", ""), ("libhkdfguard", "amd64")):
        assert installed_package_version(status, name, architecture) is None


def test_every_architecture_with_a_location_has_a_package_architecture() -> None:
    assert package_architecture(CpuArchitecture.X64) == "amd64"
    assert package_architecture(CpuArchitecture.ARM64) == "arm64"
    for architecture in CpuArchitecture:
        if architecture not in (CpuArchitecture.X64, CpuArchitecture.ARM64):
            assert package_architecture(architecture) == ""


def test_rpm_names_the_one_owning_package_when_it_is_the_librarys() -> None:
    assert rpm_owner_version("hkdfguard-libs 0.9.4\n") == "0.9.4"
    assert rpm_owner_version("libhkdfguard1 1.0.0\n") == "1.0.0"
    assert rpm_owner_version("hkdfguard-libs 0.9.4") == "0.9.4"


@pytest.mark.parametrize("output", ["", "\n", "glibc 2.39\n", "hkdfguard-libs 0.9.4\nhkdfguard-evil 9.9.9\n", "hkdfguard-libs 0.9.4\nhkdfguard-libs 0.9.5\n",
                                    "hkdfguard-libs\n", "hkdfguard-libs 0.9.4 extra\n", "file /usr/lib64/libhkdfguard.so.1 is not owned"])
def test_any_other_answer_from_rpm_is_no_version(output: str) -> None:
    assert rpm_owner_version(output, RPM_PACKAGE_NAMES) is None


def test_rpm_is_asked_only_where_dpkg_has_no_record() -> None:
    asked: list[Sequence[str]] = []

    def rpm(paths: Sequence[str]) -> str:
        asked.append(list(paths))
        return "0.9.4"

    check = LinuxNativeLibraryLoader.require_minimum_version
    check(LIBRARY, LIBRARY, "amd64", no_note, lambda: dpkg_status(stanza("install ok installed", "amd64", "0.9.4-1")), rpm_version=rpm)
    assert asked == []
    check("/usr/lib64/libhkdfguard.so.1", "/lib64/libhkdfguard.so.1", "amd64", no_note, lambda: b"", rpm_version=rpm)
    check(LIBRARY, LIBRARY, "amd64", no_note, lambda: b"", rpm_version=rpm)
    assert asked == [["/usr/lib64/libhkdfguard.so.1", "/lib64/libhkdfguard.so.1"], [LIBRARY]]


def test_an_older_rpm_is_refused() -> None:
    require_package_version(LIBRARY, "amd64", "0.9.4")
    with pytest.raises(PermissionError, match="older than the minimum"):
        require(b"", rpm="0.9.3")


# --- The version note (ElfDependencies) -----------------------------------------------------------


def note(name: bytes, note_type: int, contents: bytes, alignment: int = 4) -> bytes:
    """One note, its name and contents padded to ``alignment``."""
    def pad(data: bytes) -> bytes:
        return data + bytes(-len(data) % alignment)
    return pad(pad(struct.pack("<III", len(name), len(contents), note_type) + name) + contents)


def version_note(version: bytes, alignment: int = 4) -> bytes:
    return note(b"HKDFGuard\0", 1, version, alignment)


def note_image(*segments: bytes, alignment: int = 4) -> bytes:
    """A minimal ELF image with one PT_NOTE segment, of ``alignment``, per element of ``segments``."""
    headers = bytearray(64 + 56 * len(segments))
    headers[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<Q", headers, 32, 64)
    struct.pack_into("<HH", headers, 54, 56, len(segments))
    offset = len(headers)
    for index, segment in enumerate(segments):
        struct.pack_into("<IIQQQQQQ", headers, 64 + index * 56, 4, 4, offset, 0, 0, len(segment), len(segment), alignment)
        offset += len(segment)
    return bytes(headers) + b"".join(segments)


def parse_note(image: bytes) -> str | None:
    return ElfDependencies.read_version_note_from(
        "test.so", lambda offset, count: image[offset:offset + count] if offset + count <= len(image) else None)


BUILD_ID = note(b"GNU\0", 3, bytes(20))


@pytest.mark.parametrize("image", [
    pytest.param(note_image(version_note(b"0.9.5")), id="alone"),
    pytest.param(note_image(BUILD_ID + version_note(b"0.9.5")), id="after the build id"),
    pytest.param(note_image(BUILD_ID, version_note(b"0.9.5")), id="in a later segment"),
    pytest.param(note_image(note(b"GNU\0", 5, bytes(12), 8) + version_note(b"0.9.5", 8), alignment=8), id="in an 8-byte aligned one"),
    pytest.param(note_image(version_note(b"0.9.5")[:24 + 5]), id="without trailing padding"),
    pytest.param(note_image(note(b"HKDFGuard\0", 2, b"x") + version_note(b"0.9.5")), id="beside another type of it"),
])
def test_the_version_note_is_found_among_others(image: bytes) -> None:
    assert parse_note(image) == "0.9.5"


@pytest.mark.parametrize("image", [
    pytest.param(note_image(BUILD_ID), id="only a build id"),
    pytest.param(note_image(note(b"HKDFGuard", 1, b"0.9.5")), id="a similar name"),
    pytest.param(note_image(b""), id="an empty segment"),
])
def test_a_file_without_a_version_note_states_none(image: bytes) -> None:
    assert parse_note(image) is None


@pytest.mark.parametrize(("reason", "image"), [
    ("states its version twice", note_image(version_note(b"0.9.5") + version_note(b"9.9.9"))),
    ("states its version twice", note_image(version_note(b"0.9.5"), version_note(b"0.9.5"))),
    ("a note runs past its segment", note_image(version_note(b"0.9.5").replace(struct.pack("<I", 5), b"\xff" * 4, 1))),
    ("a note runs past its segment", note_image(b"\xff" * 4 + version_note(b"0.9.5")[4:])),
    ("a note is cut short", note_image(version_note(b"0.9.5") + b"\1\0\0\0")),
    ("its note segment runs past the end of the file", note_image(version_note(b"0.9.5"))[:-8]),
])
def test_malformed_notes_and_two_versions_are_refused(reason: str, image: bytes) -> None:
    with pytest.raises(PermissionError, match=reason) as error:
        parse_note(image)
    assert "test.so" in str(error.value)


def test_the_version_note_is_read_from_a_file(tmp_path: Path) -> None:
    library = tmp_path / "lib.so"
    library.write_bytes(note_image(version_note(b"0.9.5")))
    assert ElfDependencies.read_version_note(str(library)) == "0.9.5"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only: dpkg's and rpm's own files")
def test_the_hosts_own_records_are_read() -> None:
    status = _linux.read_package_status()
    if Path("/var/lib/dpkg/status").exists():
        architecture = package_architecture(CpuArchitecture.current())
        assert installed_package_version(status, "libc6", architecture)
    else:
        assert status == b""
    # A file no HkdfGuard package owns, whether or not this host has rpm.
    assert _linux.rpm_owner_version(["/etc/passwd"]) is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only: runs a program from a root-owned folder")
def test_rpm_must_be_roots_alone(tmp_path: Path) -> None:
    planted = tmp_path / "rpm"
    planted.write_text("#!/bin/sh\necho 'hkdfguard-libs 9.9.9'\n")
    planted.chmod(0o777)
    with pytest.raises(PermissionError):
        _linux.rpm_owner_version(["/usr/lib64/libhkdfguard.so.1"], str(planted))
    assert _linux.rpm_owner_version(["/usr/lib64/libhkdfguard.so.1"], "/usr/bin/no-such-rpm") is None
    assert _linux_version.RPM_QUERY_FORMAT.endswith("\n")
