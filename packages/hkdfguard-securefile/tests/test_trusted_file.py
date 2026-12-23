from __future__ import annotations

import errno
import io
import os
import platform
import shutil
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.securefile import FileTooLargeError, KeyFileTrust, TrustedFile
from hkdfguard.securefile._unix import UnixKeyFileChecks
from hkdfguard_test_support import current_user_trust, trusted_directory

IS_WINDOWS = sys.platform == "win32"
IS_UNIX = sys.platform.startswith("linux") or (sys.platform == "darwin" and platform.machine() == "arm64")
real_files = pytest.mark.skipif(not (IS_WINDOWS or IS_UNIX), reason="Windows, Linux and Apple silicon macOS only.")
unix_only = pytest.mark.skipif(not IS_UNIX, reason="Linux and Apple silicon macOS only.")


def running_as_root() -> bool:
    return not IS_WINDOWS and os.geteuid() == 0  # type: ignore[attr-defined,unused-ignore]


# --- Contents --------------------------------------------------------------------------------------


def test_read_contents_returns_what_was_read_in_a_buffer_the_caller_owns() -> None:
    contents = os.urandom(300)

    result = TrustedFile.read_contents(io.BytesIO(contents).readinto, "secret", 1024)

    assert result == contents
    assert isinstance(result, bytearray)


def test_read_contents_an_empty_file_is_returned_empty() -> None:
    assert TrustedFile.read_contents(io.BytesIO(b"").readinto, "secret", 16) == bytearray()


def test_read_contents_exactly_the_limit_is_accepted() -> None:
    contents = os.urandom(64)

    assert TrustedFile.read_contents(io.BytesIO(contents).readinto, "secret", 64) == contents


def test_read_contents_over_the_limit_is_refused_reading_only_one_byte_past() -> None:
    stream = io.BytesIO(bytes(4096))

    with pytest.raises(FileTooLargeError, match="'secret' is larger than 100 bytes") as error:
        TrustedFile.read_contents(stream.readinto, "secret", 100)
    assert stream.tell() == 101
    assert isinstance(error.value, OSError)


def test_read_contents_reads_until_the_end_however_the_reads_are_split() -> None:
    contents = os.urandom(200)
    chunks = [contents[:1], contents[1:150], contents[150:]]

    def readinto(view: memoryview) -> int:
        if not chunks:
            return 0
        chunk = chunks.pop(0)
        view[:len(chunk)] = chunk
        return len(chunk)

    assert TrustedFile.read_contents(readinto, "secret", 256) == contents


@pytest.mark.parametrize("size", [32, 128])
def test_read_contents_zeroes_its_buffer_whether_it_returns_or_refuses(size: int) -> None:
    limit = 64
    seen: list[memoryview] = []

    def readinto(view: memoryview) -> int:
        seen.append(view)
        if len(seen) > 1:
            return 0
        count = min(size, len(view))
        view[:count] = b"\xab" * count
        return count

    if size > limit:
        with pytest.raises(FileTooLargeError):
            TrustedFile.read_contents(readinto, "secret", limit)
    else:
        assert TrustedFile.read_contents(readinto, "secret", limit) == b"\xab" * size
    assert bytes(seen[0].obj) == bytes(limit + 1)


def test_parse_contents_hands_a_read_only_view_to_parse_and_zeroes_the_buffer_after() -> None:
    contents = os.urandom(48)
    views: list[memoryview] = []

    def parse(view: memoryview) -> bytes:
        views.append(view)
        assert view.readonly
        return bytes(view)

    assert TrustedFile.parse_contents(io.BytesIO(contents).readinto, "secret", 64, parse) == contents
    with pytest.raises(ValueError, match="released"):
        len(views[0])


def test_parse_contents_zeroes_the_buffer_when_parse_raises() -> None:
    buffers: list[bytearray] = []

    def readinto(view: memoryview) -> int:
        if buffers:
            return 0
        buffers.append(view.obj)  # type: ignore[arg-type]
        view[:8] = b"\xcd" * 8
        return 8

    def parse(view: memoryview) -> None:
        raise ValueError("not a certificate")

    with pytest.raises(ValueError, match="not a certificate"):
        TrustedFile.parse_contents(readinto, "secret", 16, parse)
    assert buffers[0] == bytes(17)


def test_parse_contents_over_the_limit_is_refused_without_calling_parse() -> None:
    called: list[bool] = []

    with pytest.raises(FileTooLargeError):
        TrustedFile.parse_contents(io.BytesIO(bytes(32)).readinto, "secret", 16, lambda view: called.append(True))
    assert not called


def test_an_error_reading_is_passed_on() -> None:
    def readinto(view: memoryview) -> int:
        raise OSError("disk on fire")

    with pytest.raises(OSError, match="disk on fire"):
        TrustedFile.read_contents(readinto, "secret", 16)


# --- Arguments ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("path", "expected"), [(None, TypeError), (b"secret", TypeError), ("", ValueError), ("se\0cret", ValueError)])
def test_read_refuses_a_missing_or_unusable_path_before_anything_is_examined(path: object, expected: type[Exception]) -> None:
    with pytest.raises(expected):
        TrustedFile.read(path, KeyFileTrust.ADMINISTRATORS_ONLY, 16)  # type: ignore[arg-type]
    with pytest.raises(expected):
        TrustedFile.read_with(path, KeyFileTrust.ADMINISTRATORS_ONLY, 16, bytes)  # type: ignore[arg-type]


@pytest.mark.parametrize("trust", [None, "S-1-5-18"])
def test_read_refuses_a_missing_trust(trust: object) -> None:
    with pytest.raises(TypeError):
        TrustedFile.read("secret", trust, 16)  # type: ignore[arg-type]


@pytest.mark.parametrize(("max_bytes", "expected"), [(0, ValueError), (-1, ValueError), (sys.maxsize, ValueError), (None, TypeError),
                                                     (True, TypeError), (16.0, TypeError)])
def test_read_refuses_a_limit_that_isnt_a_positive_int_one_buffer_can_hold(max_bytes: object, expected: type[Exception]) -> None:
    with pytest.raises(expected):
        TrustedFile.read("secret", KeyFileTrust.ADMINISTRATORS_ONLY, max_bytes)  # type: ignore[arg-type]


def test_read_with_refuses_a_parse_that_isnt_callable() -> None:
    with pytest.raises(TypeError, match="parse"):
        TrustedFile.read_with("secret", KeyFileTrust.ADMINISTRATORS_ONLY, 16, None)  # type: ignore[arg-type]


def test_read_off_the_supported_platforms_is_not_implemented(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "freebsd14")
    with pytest.raises(NotImplementedError, match="Windows, Linux and macOS only"):
        TrustedFile.read("/etc/hkdfguard/secret", KeyFileTrust.ADMINISTRATORS_ONLY, 16)


def test_read_on_an_intel_mac_is_not_implemented(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    with pytest.raises(NotImplementedError, match="Apple silicon Macs only; this process is x86_64"):
        TrustedFile.read("/etc/hkdfguard/secret", KeyFileTrust.ADMINISTRATORS_ONLY, 16)


# --- Real files --------------------------------------------------------------------------------------


@real_files
def test_read_a_file_in_a_trusted_folder_is_read_whatever_its_contents() -> None:
    # 32 random bytes: a key file would be refused as an unwrapped key; TrustedFile has no such rule.
    contents = os.urandom(32)
    with trusted_directory() as directory:
        path = directory / "secret"
        path.write_bytes(contents)

        assert TrustedFile.read(path, current_user_trust(), 64) == contents
        assert TrustedFile.read(str(path), current_user_trust(), 32) == contents
        assert TrustedFile.read_with(path, current_user_trust(), 64, bytes) == contents


@real_files
def test_read_an_empty_file_is_read_as_empty() -> None:
    with trusted_directory() as directory:
        path = directory / "empty"
        path.write_bytes(b"")

        assert TrustedFile.read(path, current_user_trust(), 16) == bytearray()
        assert TrustedFile.read_with(path, current_user_trust(), 16, len) == 0


@real_files
def test_read_a_file_over_the_limit_is_refused() -> None:
    with trusted_directory() as directory:
        path = directory / "huge"
        path.write_bytes(bytes(1025))

        with pytest.raises(FileTooLargeError, match="larger than 1024 bytes"):
            TrustedFile.read(path, current_user_trust(), 1024)
        with pytest.raises(FileTooLargeError):
            TrustedFile.read_with(path, current_user_trust(), 1024, bytes)


@real_files
def test_read_a_missing_file_or_folder_is_not_found_and_distinguishable_from_a_refusal() -> None:
    with trusted_directory() as directory:
        for missing in (directory / "missing", directory / "missing" / "secret"):
            with pytest.raises(FileNotFoundError):
                TrustedFile.read(missing, current_user_trust(), 16)
            with pytest.raises(FileNotFoundError):
                TrustedFile.read_with(missing, current_user_trust(), 16, bytes)


@real_files
def test_read_a_file_in_the_users_own_folder_is_refused_by_default() -> None:
    if running_as_root():
        pytest.skip("Running as root, whose files are trusted.")
    with trusted_directory() as directory:
        path = directory / "secret"
        path.write_bytes(b"enc::v1::AAAA")

        with pytest.raises(PermissionError, match="not trusted"):
            TrustedFile.read(path, KeyFileTrust.ADMINISTRATORS_ONLY, 64)
        with pytest.raises(PermissionError, match="not trusted"):
            TrustedFile.read_with(path, KeyFileTrust.ADMINISTRATORS_ONLY, 64, bytes)


@unix_only
def test_read_on_unix_a_file_under_the_shared_temp_directory_is_refused() -> None:
    # /tmp is writable by everyone (sticky or not), so nothing beneath it is trusted.
    directory = Path("/tmp") / f"hkdfguard-{uuid.uuid4().hex}"
    directory.mkdir()
    try:
        path = directory / "secret"
        path.write_bytes(b"enc::v1::AAAA")

        with pytest.raises(PermissionError, match="not trusted"):
            TrustedFile.read(path, current_user_trust(), 64)
    finally:
        shutil.rmtree(directory)


# --- macOS extended ACLs ----------------------------------------------------------------------------


def _chmod_acl(path: Path, entry: str) -> None:
    subprocess.run(["/bin/chmod", "+a", entry, str(path)], check=True, capture_output=True)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: extended ACLs")
@pytest.mark.parametrize("on_folder", [False, True])
def test_an_acl_entry_letting_another_account_write_is_refused(on_folder: bool) -> None:
    # The mode bits don't show it: chmod +a leaves the file 0644 and its folder 0755.
    with trusted_directory() as directory:
        file = directory / "v1.key"
        file.write_bytes(b"key")
        _chmod_acl(directory if on_folder else file, "user:nobody allow write,add_file")
        with pytest.raises(PermissionError, match="access control list entry"):
            TrustedFile.read(file, current_user_trust(), 1024)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: extended ACLs")
def test_an_acl_entry_that_denies_or_only_reads_is_accepted() -> None:
    with trusted_directory() as directory:
        file = directory / "v1.key"
        file.write_bytes(b"key")
        _chmod_acl(file, "user:nobody deny write")
        _chmod_acl(file, "user:nobody allow read")
        _chmod_acl(directory, "user:nobody allow list")
        _chmod_acl(directory, "user:nobody allow add_file,only_inherit,file_inherit")
        assert bytes(TrustedFile.read(file, current_user_trust(), 1024)) == b"key"


# --- Linux POSIX ACLs -----------------------------------------------------------------------------


def _set_posix_acl(path: Path, *named: tuple[int, int, int], mask: int = 7) -> None:
    """setfacl's own write: the base entries from the path's mode, the named entries, and a mask, in
    the order the kernel requires - by tag, then id."""
    mode = path.stat().st_mode
    no_id = 0xFFFFFFFF
    entries = sorted([(0x01, (mode >> 6) & 7, no_id), *named, (0x04, (mode >> 3) & 7, no_id), (0x10, mask, no_id), (0x20, mode & 7, no_id)],
                     key=lambda entry: (entry[0], entry[2]))
    data = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)
    try:
        os.setxattr(path, "system.posix_acl_access", data)  # type: ignore[attr-defined,unused-ignore]
    except OSError as error:
        if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            pytest.skip("This filesystem has no POSIX ACLs.")
        raise


linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only: POSIX ACLs")
NOBODY = 65534


@linux_only
@pytest.mark.parametrize("on_folder", [False, True])
def test_a_posix_acl_entry_letting_another_account_write_is_refused_where_the_mode_bits_pass(on_folder: bool) -> None:
    # The review's case: the folder's group is trusted, so its group-write bit - the ACL's mask - passes.
    with trusted_directory() as directory:
        file = directory / "v1.key"
        file.write_bytes(b"key")
        target = directory if on_folder else file
        target.chmod(0o775 if on_folder else 0o664)
        assert TrustedFile.read(file, current_user_trust(), 1024) == b"key"
        for named in ((0x02, 7, NOBODY), (0x08, 6, NOBODY)):
            _set_posix_acl(target, named)
            with pytest.raises(PermissionError, match=f"lets (uid|group) {NOBODY} change it \\(remove it with setfacl -x\\)"):
                TrustedFile.read(file, current_user_trust(), 1024)


@linux_only
def test_a_posix_acl_entry_that_only_reads_or_is_masked_is_accepted() -> None:
    with trusted_directory() as directory:
        file = directory / "v1.key"
        file.write_bytes(b"key")
        _set_posix_acl(file, (0x02, 4, NOBODY))
        _set_posix_acl(directory, (0x02, 7, NOBODY), (0x08, 7, NOBODY), mask=5)
        assert TrustedFile.read(file, current_user_trust(), 1024) == b"key"


# --- The file opened is the file checked -------------------------------------------------------------


@unix_only
@pytest.mark.parametrize("swap", ["replace", "fifo"])
def test_a_file_swapped_between_the_checks_and_the_open_is_refused(monkeypatch: pytest.MonkeyPatch, swap: str) -> None:
    resolve = UnixKeyFileChecks.resolve_trusted

    def resolve_then_swap(*arguments: Any) -> str:
        resolved = resolve(*arguments)
        # Made beside it, then moved over it, so it can't be given the checked file's freed inode.
        replacement = resolved + ".new"
        if swap == "fifo":
            os.mkfifo(replacement)  # type: ignore[attr-defined,unused-ignore]
        else:
            Path(replacement).write_bytes(b"other")
        os.replace(replacement, resolved)
        return resolved

    with trusted_directory() as directory:
        file = directory / "v1.key"
        file.write_bytes(b"key")
        monkeypatch.setattr(UnixKeyFileChecks, "resolve_trusted", staticmethod(resolve_then_swap))
        with pytest.raises(PermissionError, match="changed between its checks and its opening"):
            TrustedFile.read(file, current_user_trust(), 1024)


@unix_only
def test_require_root_controlled_on_real_paths(tmp_path: Path) -> None:
    assert TrustedFile.require_root_controlled("/usr/lib", directory=True, what="a library directory")
    assert not TrustedFile.require_root_controlled("/usr/lib/hkdfguard-absent-module.so", what="a module")
    with pytest.raises(PermissionError, match="is not a regular file"):
        TrustedFile.require_root_controlled("/usr/lib", what="a module")
    with pytest.raises(ValueError, match="not an absolute path"):
        TrustedFile.require_root_controlled("usr/lib", directory=True, what="a library directory")
    if os.geteuid() != 0:  # type: ignore[attr-defined,unused-ignore]
        # The test's own temporary directory is this user's, not root's.
        with pytest.raises(PermissionError, match=r"^a module '.*' is not trusted"):
            TrustedFile.require_root_controlled(str(tmp_path / "module.so"), what="a module")
