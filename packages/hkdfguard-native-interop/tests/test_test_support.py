"""hkdfguard_test_support: the one test service, the directories a test may write a file the native
library reads, and the deadline on the first native call on macOS."""

from __future__ import annotations

import ctypes
import os
import stat
import sys
import threading
from pathlib import Path

import pytest
from hkdfguard_test_support import (
    DEFAULT_TEST_SERVICE,
    SERVICE_VARIABLE,
    await_native_access,
    key_file_directory,
    key_file_root,
    long_path,
    private_key_directory,
    private_key_directory_root,
    provisioned_service,
    untrusted_directory,
    write_key_file,
)


def test_the_long_path_helper_expands_short_names(tmp_path: Path) -> None:
    directory = long_path(tmp_path) / "a folder with a long name"
    directory.mkdir()
    short = directory
    if sys.platform == "win32":
        buffer = ctypes.create_unicode_buffer(32_767)
        if 0 < ctypes.WinDLL("kernel32").GetShortPathNameW(str(directory), buffer, len(buffer)) < len(buffer):
            short = Path(buffer.value)  # the same as directory where the volume has no 8.3 names

    assert long_path(short) == directory


linux_only = pytest.mark.skipif(sys.platform != "linux", reason="Linux only.")


def test_a_key_file_directory_is_private_beneath_the_platform_root_and_removed() -> None:
    with key_file_directory() as directory:
        root, _ = key_file_root()
        assert root is not None and directory.parent == root
        if sys.platform != "win32":
            uid = os.geteuid()  # type: ignore[attr-defined,unused-ignore]
            status = os.lstat(directory)
            assert stat.S_ISDIR(status.st_mode) and stat.S_IMODE(status.st_mode) == 0o700 and status.st_uid == uid
            path = write_key_file(directory / "dek.key", bytes(132))
            assert stat.S_IMODE(os.lstat(path).st_mode) == 0o600
        if sys.platform == "linux":
            assert untrusted_directory(directory, os.geteuid()) is None  # type: ignore[attr-defined,unused-ignore]
            assert Path("/var/lib/hkdfguard/keys") in directory.parents
        if sys.platform == "darwin":
            assert directory.parent.parent.name == ".hkdfguard" and directory.parent.name == "python-tests"
    assert not directory.exists()


@linux_only
def test_untrusted_directory_refuses_group_or_world_writable_directories_sticky_or_not(tmp_path: Path) -> None:
    uid = os.geteuid()  # type: ignore[attr-defined,unused-ignore]
    with private_key_directory() as directory:
        for mode, sticky in ((0o1777, True), (0o777, False), (0o770, False), (0o702, False)):
            shared = directory / f"mode-{mode:o}"
            shared.mkdir()
            shared.chmod(mode)
            (shared / "inner").mkdir(mode=0o700)

            for path in (shared, shared / "inner"):
                reason = untrusted_directory(path, uid)
                assert reason is not None and f"'{shared}'" in reason and "writable by its group or by other users" in reason
                assert ("sticky" in reason) == sticky
        link = directory / "link"
        link.symlink_to(directory)
        assert "symbolic link" in (untrusted_directory(link, uid) or "")
        assert "owned by uid" in (untrusted_directory(directory, uid + 1) or "")  # this user's directory, judged for another
    if os.stat("/tmp").st_mode & stat.S_IWOTH:
        assert "'/tmp'" in (untrusted_directory(Path("/tmp"), uid) or "")


@linux_only
def test_the_private_root_prefers_a_trusted_runtime_directory_then_home_and_otherwise_says_why() -> None:
    uid = os.geteuid()  # type: ignore[attr-defined,unused-ignore]
    with private_key_directory() as directory:
        runtime, home, shared = directory / "runtime", directory / "home", directory / "shared"
        runtime.mkdir(mode=0o700)
        home.mkdir(mode=0o700)
        shared.mkdir()
        shared.chmod(0o1777)

        assert private_key_directory_root({"XDG_RUNTIME_DIR": str(runtime), "HOME": str(home)}, uid, "") == (runtime / "hkdfguard-tests", "")
        assert stat.S_IMODE(os.lstat(runtime / "hkdfguard-tests").st_mode) == 0o700

        expected = home / ".cache" / "hkdfguard-tests"
        assert private_key_directory_root({"XDG_RUNTIME_DIR": str(shared), "HOME": str(home)}, uid, "") == (expected, "")
        assert private_key_directory_root({"HOME": str(home)}, uid, "") == (expected, "")
        assert private_key_directory_root({}, uid, str(home)) == (expected, "")
        assert stat.S_IMODE(os.lstat(home / ".cache").st_mode) == 0o700

        (shared / "home").mkdir(mode=0o700)
        root, reason = private_key_directory_root({"XDG_RUNTIME_DIR": "relative", "HOME": str(shared / "home")}, uid, "")
        assert root is None
        assert "not an absolute path" in reason and f"'{shared}'" in reason and "sticky" in reason and "/tmp" in reason

        loose = directory / "loose"
        loose.mkdir(mode=0o700)
        (loose / ".cache").mkdir(mode=0o700)
        (loose / ".cache").chmod(0o775)
        root, reason = private_key_directory_root({"HOME": str(loose)}, uid, "")
        assert root is None and f"'{loose / '.cache'}'" in reason and "XDG_RUNTIME_DIR is not set" in reason


@linux_only
def test_without_a_private_root_the_key_directory_skips_rather_than_passes() -> None:
    with private_key_directory() as directory:
        shared = directory / "shared"
        shared.mkdir()
        shared.chmod(0o1777)
        (shared / "home").mkdir(mode=0o700)

        with pytest.raises(pytest.skip.Exception, match=r"No private directory for key files.*sticky"), \
                private_key_directory({"HOME": str(shared / "home")}):
            pytest.fail("a key directory under a sticky, world-writable directory")
        assert not (shared / "home" / ".cache").exists()  # nothing is made under an untrusted home


def test_off_macos_waiting_for_native_access_never_calls() -> None:
    calls: list[str] = []

    await_native_access("hkdfguard.test.elsewhere", calls.append, platform="linux")
    await_native_access("hkdfguard.test.elsewhere", calls.append, platform="win32")

    assert calls == []


def test_on_macos_a_first_native_call_that_never_returns_fails_saying_why_and_once_per_service() -> None:
    release = threading.Event()
    calls: list[str] = []

    def blocked(service: str) -> None:
        calls.append(service)
        release.wait(30)

    try:
        for _ in range(2):
            with pytest.raises(pytest.fail.Exception, match=r"'hkdfguard\.test\.blocked'.*keychain.*Always Allow.*\(-18\)"):
                await_native_access("hkdfguard.test.blocked", blocked, timeout=0.05, platform="darwin")
    finally:
        release.set()
    assert calls == ["hkdfguard.test.blocked"]


def test_on_macos_a_first_native_call_that_answers_in_time_passes_whatever_it_answered() -> None:
    calls: list[str] = []

    def refused(service: str) -> None:
        calls.append(service)
        raise RuntimeError("status -18")

    await_native_access("hkdfguard.test.answers", refused, timeout=30, platform="darwin")
    await_native_access("hkdfguard.test.answers", refused, timeout=30, platform="darwin")

    assert calls == ["hkdfguard.test.answers"]


def test_the_shared_service_is_the_variable_or_the_one_default_test_service() -> None:
    assert DEFAULT_TEST_SERVICE == "com.hkdfguard.integration.test.221"
    name, reason = provisioned_service()
    if os.environ.get(SERVICE_VARIABLE):
        assert (name, reason) == (os.environ[SERVICE_VARIABLE], "")
    elif name is not None:
        assert name == DEFAULT_TEST_SERVICE and sys.platform in ("win32", "darwin")
    else:
        assert reason
