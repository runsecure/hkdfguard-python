"""L1: the system libraries the loaders' checks call through can't be planted; and the macOS
extended ACLs those checks read through them.

A library loaded by a bare name is searched for, and a copy planted where the search looks first
would answer every check made through it. Each is loaded so that no search happens: libc and
libSystem only as the copy this process already runs on, kernel32 only from System32."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.native.interop import _linux, _macos, _macos_acl, _win32
from hkdfguard.native.interop._unix import UnixFileStatus


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> object:
        self.calls.append((args, kwargs))
        return object()


@pytest.mark.skipif(not hasattr(os, "RTLD_NOLOAD"), reason="Unix only: RTLD_NOLOAD")
def test_libc_and_libsystem_are_only_the_copies_already_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _Recorder()
    monkeypatch.setattr(ctypes, "CDLL", recorder)
    _linux._libc()
    _macos._lib_system()
    assert [args[0] for args, _ in recorder.calls] == ["libc.so.6", "/usr/lib/libSystem.B.dylib"]
    assert all(kwargs["mode"] & os.RTLD_NOLOAD for _, kwargs in recorder.calls)  # type: ignore[attr-defined,unused-ignore]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only")
def test_this_processs_libsystem_is_found_without_loading_it() -> None:
    assert _macos._lib_system().getpid() == os.getpid()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux only")
def test_this_processs_libc_is_found_without_loading_it() -> None:
    assert _linux._libc().getpid() == os.getpid()


def test_kernel32_is_loaded_from_system32_only(monkeypatch: pytest.MonkeyPatch) -> None:
    recorder = _Recorder()
    monkeypatch.setattr(ctypes, "WinDLL", recorder, raising=False)
    _win32._kernel32.__wrapped__()
    [(args, kwargs)] = recorder.calls
    assert args == ("kernel32.dll",)
    assert kwargs["winmode"] == _win32.LOAD_LIBRARY_SEARCH_SYSTEM32


# --- macOS extended ACLs ----------------------------------------------------------------------------


def test_the_acl_reader_is_the_same_file_as_securefiles() -> None:
    # One reader, kept in both packages, as .NET compiles one source file into both assemblies.
    import hkdfguard.securefile._macos_acl as securefile_copy

    assert Path(_macos_acl.__file__).read_bytes() == Path(securefile_copy.__file__).read_bytes()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: extended ACLs")
def test_a_status_lists_whom_an_allow_entry_lets_write(tmp_path: Path) -> None:
    file = tmp_path / "library.dylib"
    file.write_bytes(b"")
    assert UnixFileStatus.of(str(file)).acl_write_grants == ()

    nobody = int(subprocess.run(["/usr/bin/id", "-u", "nobody"], check=True, capture_output=True, text=True).stdout)
    for entry in ("user:nobody deny write", "user:nobody allow read", "user:nobody allow write"):
        subprocess.run(["/bin/chmod", "+a", entry, str(file)], check=True, capture_output=True)
    subprocess.run(["/bin/chmod", "+a", "group:staff allow add_file", str(tmp_path)], check=True, capture_output=True)
    subprocess.run(["/bin/chmod", "+a", "user:nobody allow add_file,only_inherit,file_inherit", str(tmp_path)], check=True, capture_output=True)

    # Only the allow entry granting a write right counts; the mode bits never showed it.
    assert UnixFileStatus.of(str(file)).acl_write_grants == (_macos_acl.AclWriteGrant(False, nobody),)
    assert UnixFileStatus.of(str(file)).mode == 0o644
    assert UnixFileStatus.of(str(tmp_path)).acl_write_grants == (_macos_acl.AclWriteGrant(True, 20),)  # staff, gid 20 on every Mac
    link = tmp_path / "link"
    link.symlink_to(file)
    assert UnixFileStatus.of(str(link)).acl_write_grants == ()


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: extended ACLs")
def test_the_system_directories_above_an_install_pass_the_acl_rule() -> None:
    for directory in ("/", "/Library", "/Library/Application Support", "/Users"):
        status = UnixFileStatus.of(directory)
        _macos.MacOsNativeLibraryLoader.verify_component(directory, status, [0])


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS only: Security.framework")
def test_the_revocation_pass_runs_the_real_check() -> None:
    # No HkdfGuard-signed file here: an unsigned one fails the requirement either way, which shows the
    # call with kSecCSEnforceRevocationChecks reaches Security.framework and comes back, offline or not.
    requirement = _macos.MacOsNativeLibraryLoader.CODE_REQUIREMENT
    assert _macos._check_code_signature_revocation(sys.executable, requirement) != 0
    assert _macos._check_code_signature(sys.executable, requirement) != 0


@pytest.mark.skipif(sys.platform != "darwin" or not os.path.isfile(_macos.MacOsNativeLibraryLoader.system_path()),
                    reason="macOS with the HkdfGuard native library installed")
def test_the_installed_library_passes_the_revocation_pass_and_the_acl_rule() -> None:
    loader = _macos.MacOsNativeLibraryLoader
    path = loader.system_path()
    loader.verify_not_revoked(path, _macos._check_code_signature_revocation)
    loader.verify_location(path, UnixFileStatus.of, [0])
