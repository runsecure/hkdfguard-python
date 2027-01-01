"""The macOS loader's version check and home-folder rule, on Mach-O images built in memory - so they run on every platform."""

from __future__ import annotations

import errno
import struct
import sys
from pathlib import Path

import pytest
from hkdfguard.native.interop import NativeLibraryNotFoundError
from hkdfguard.native.interop._macos import MacOsNativeLibraryLoader as Loader

ARM64 = 0x0100000C
X86_64 = 0x01000007


def version(major: int, minor: int, patch: int) -> int:
    return (major << 16) | (minor << 8) | patch


def id_dylib(v: int) -> bytes:
    # cmd, cmdsize, name offset, timestamp, current, compatibility, then "x\0" padded to 32 bytes
    return struct.pack("<IIIIII", 0xD, 32, 24, 0, v, version(1, 0, 0)) + b"x".ljust(8, b"\0")


def dylib_command(cmd: int, name: str) -> bytes:
    # LC_LOAD_DYLIB and its kin: the dylib_command header, then the NUL-terminated name padded to 8 bytes
    encoded = name.encode("utf-8") + b"\0"
    size = 24 + (len(encoded) + 7) // 8 * 8
    return struct.pack("<IIIIII", cmd, size, 24, 0, version(1, 0, 0), version(1, 0, 0)) + encoded.ljust(size - 24, b"\0")


def other_command() -> bytes:  # LC_UUID
    return struct.pack("<II", 0x1B, 24) + bytes(16)


def thin_image(cputype: int, *commands: bytes) -> bytes:
    body = b"".join(commands)
    return struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 0, 6, len(commands), len(body), 0, 0) + body


def fat_image(*slices: tuple[int, bytes]) -> bytes:
    out = bytearray(4096 * (len(slices) + 1))
    struct.pack_into(">II", out, 0, 0xCAFEBABE, len(slices))
    for i, (cpu, image) in enumerate(slices):
        struct.pack_into(">IIIII", out, 8 + 20 * i, cpu, 0, 4096 * (i + 1), len(image), 12)
        out[4096 * (i + 1):4096 * (i + 1) + len(image)] = image
    return bytes(out)


def patched(image: bytes, offset: int, value: int) -> bytes:
    copy = bytearray(image)
    struct.pack_into("<I", copy, offset, value)
    return bytes(copy)


def test_reads_lc_id_dylib_from_a_thin_arm64_image() -> None:
    assert Loader.dylib_current_version(thin_image(ARM64, other_command(), id_dylib(version(0, 9, 0)))) == version(0, 9, 0)


def test_accepts_the_minimum_and_above_and_refuses_below_it() -> None:
    assert version(0, 9, 4) == Loader.MINIMUM_LIBRARY_VERSION
    for v in (version(0, 9, 4), version(0, 9, 5), version(0, 10, 0), version(1, 0, 0)):
        Loader.require_minimum_version("/lib.dylib", thin_image(ARM64, id_dylib(v)))
    with pytest.raises(PermissionError, match=r"/lib\.dylib.*0\.9\.3.*0\.9\.4"):
        Loader.require_minimum_version("/lib.dylib", thin_image(ARM64, id_dylib(version(0, 9, 3))))


GOOD = thin_image(ARM64, other_command(), id_dylib(version(0, 9, 4)))
MALFORMED = {
    "empty": b"",
    "truncated header": GOOD[:20],
    "truncated load commands": GOOD[:-8],
    "cmdsize overflow": patched(GOOD, 36, 0xFFFFFFF8),
    "cmdsize not 8-aligned": patched(GOOD, 36, 20),
    "cmdsize below 8": patched(GOOD, 36, 4),
    "ncmds beyond sizeofcmds": patched(thin_image(ARM64, other_command()), 16, 5),
    "sizeofcmds past the read": patched(thin_image(ARM64, id_dylib(version(0, 9, 0))), 20, 1 << 20),
    "wrong magic": patched(GOOD, 0, 0xFEEDFACE),
    "no LC_ID_DYLIB": thin_image(ARM64, other_command()),
    "x86_64-only thin file": thin_image(X86_64, id_dylib(version(0, 9, 0))),
    "fat without arm64": fat_image((X86_64, thin_image(X86_64, id_dylib(version(0, 9, 0))))),
}


@pytest.mark.parametrize("name", MALFORMED)
def test_refuses_what_is_not_a_well_formed_arm64_dylib(name: str) -> None:
    with pytest.raises(ValueError):
        Loader.dylib_current_version(MALFORMED[name])
    with pytest.raises(PermissionError, match=r"/lib\.dylib"):
        Loader.require_minimum_version("/lib.dylib", MALFORMED[name])


def test_reads_the_arm64_slice_of_a_fat_image_and_refuses_one_beyond_the_bytes_read() -> None:
    data = fat_image((X86_64, thin_image(X86_64, id_dylib(version(1, 0, 0)))), (ARM64, thin_image(ARM64, id_dylib(version(0, 10, 0)))))
    assert Loader.dylib_current_version(data) == version(0, 10, 0)
    for cut in (2 * 4096 + 16, 2 * 4096):
        with pytest.raises(ValueError):
            Loader.dylib_current_version(data[:cut])
    assert Loader.format_version(version(0, 10, 0)) == "0.10.0"


def test_accepts_the_release_installed_on_this_machine_when_there_is_one() -> None:
    path = Path(Loader.system_path())
    if not path.exists():
        pytest.skip(f"no system install at {path}")
    with path.open("rb") as file:
        Loader.require_minimum_version(str(path), file.read(Loader.VERSION_READ_LIMIT))


@pytest.mark.parametrize(("home", "expected"), [("/Users/dev", "/Users/dev"), (None, ""), ("", ""), ("Users/dev", ""), ("~/dev", "")])
def test_only_an_absolute_home_from_a_successful_account_lookup_is_used(home: str | None, expected: str) -> None:
    assert Loader.home_from_account(home) == expected


def test_with_no_usable_home_only_the_system_install_is_considered() -> None:
    probed: list[str] = []

    def probe(path: str) -> int:
        probed.append(path)
        return errno.ENOENT

    with pytest.raises(NativeLibraryNotFoundError):
        Loader.choose_path(probe, Loader.home_from_account(None), True)
    assert probed == [Loader.system_path()]


LIB_SYSTEM = "/usr/lib/libSystem.B.dylib"


def test_reads_every_dependency_in_order_whatever_its_kind_and_skips_other_commands() -> None:
    image = thin_image(ARM64, dylib_command(0xC, LIB_SYSTEM), other_command(), id_dylib(version(0, 9, 4)), dylib_command(0x80000018, "/weak"),
                       dylib_command(0x8000001F, "/reexport"), dylib_command(0x20, "/lazy"), dylib_command(0x80000023, "/upward"))
    parsed = Loader.dylib_image(image)
    assert parsed.version == version(0, 9, 4)
    assert parsed.dependencies == (LIB_SYSTEM, "/weak", "/reexport", "/lazy", "/upward")


@pytest.mark.parametrize(("command", "reason"), [
    (struct.pack("<IIIIII", 0xC, 24, 24, 0, 0, 0), "outside itself"),
    (struct.pack("<IIIIII", 0xC, 32, 24, 0, 0, 0) + bytes(8), "unterminated or empty"),
    (struct.pack("<IIIIII", 0xC, 32, 40, 0, 0, 0) + b"/x\0".ljust(8, b"\0"), "outside itself"),
    (struct.pack("<IIIIII", 0xC, 32, 24, 0, 0, 0) + b"/abcdefg", "unterminated"),
    (struct.pack("<IIIIII", 0xC, 32, 24, 0, 0, 0) + b"/\xff\0".ljust(8, b"\0"), "aren't UTF-8"),
    (struct.pack("<IIII", 0xC, 16, 24, 0), "too short for a dylib command"),
])
def test_refuses_a_dependency_whose_name_cant_be_read(command: bytes, reason: str) -> None:
    with pytest.raises(PermissionError, match=reason):
        Loader.require_minimum_version("/lib.dylib", thin_image(ARM64, id_dylib(version(0, 9, 4)), command))


def test_refuses_two_ids() -> None:
    with pytest.raises(ValueError, match="more than one LC_ID_DYLIB"):
        Loader.dylib_image(thin_image(ARM64, id_dylib(version(0, 9, 4)), id_dylib(version(0, 9, 3))))


def test_refuses_a_fat_image_with_two_arm64_slices_whichever_dyld_would_map() -> None:
    # An arm64e slice of the current release beside an old arm64 one: dyld maps one by the process's subtype.
    current = thin_image(ARM64, id_dylib(version(0, 9, 4)))
    old = thin_image(ARM64, id_dylib(version(0, 9, 0)))
    with pytest.raises(PermissionError, match="2 arm64 slices"):
        Loader.require_minimum_version("/lib.dylib", fat_image((ARM64, current), (ARM64, old)))
    assert Loader.dylib_image(fat_image((X86_64, old), (ARM64, current))).version == version(0, 9, 4)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: dyld's shared cache")
def test_the_release_installed_on_this_machine_depends_only_on_the_shared_cache() -> None:
    from hkdfguard.native.interop._macos import _in_shared_cache, _read_start

    path = Loader.system_path()
    if not Path(path).exists():
        pytest.skip("no system install of the native library")
    image = Loader.require_minimum_version(path, _read_start(path, Loader.VERSION_READ_LIMIT))
    assert LIB_SYSTEM in image.dependencies
    Loader.require_trusted_dependencies(path, image.dependencies, _in_shared_cache)
    assert not _in_shared_cache("/usr/local/lib/libhkdfguard-not-a-library.dylib")
