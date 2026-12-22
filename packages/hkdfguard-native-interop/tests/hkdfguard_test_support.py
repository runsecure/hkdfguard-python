"""What the native integration tests in every package share: the one test service, how it is chosen,
where a test may write a key file the native library reads, and the deadline on the first native
call. Not part of any distribution: the workspace's pytest and mypy settings put this directory on
the import path."""

from __future__ import annotations

import atexit
import base64
import contextlib
import ctypes
import functools
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import IO, TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from hkdfguard.securefile import KeyFileTrust

# --- The test service -------------------------------------------------------------------------------

DEFAULT_TEST_SERVICE = "com.hkdfguard.integration.test.221"
"""The test KEK every platform's provisioning creates and every HkdfGuard port shares:
scripts/provision-windows-test-key.ps1, scripts/provision-linux-test-key.sh, and
the hkdfguard tool on macOS."""

SERVICE_VARIABLE = "HKDFGUARD_TEST_SERVICE"
"""Names a service already provisioned on this machine. It always wins over DEFAULT_TEST_SERVICE,
and setting it means the native tests must run."""

OTHER_SERVICE_VARIABLE = "HKDFGUARD_TEST_SERVICE_OTHER"
"""An optional second provisioned service, for the cross-service isolation tests."""

MACOS_PROVISIONING_TOOL = "hkdfguard"


UNPROVISIONED_SERVICE = "hkdfguard.integrationtest.unprovisioned"
"""A service no test host provisions: a call under it fails for want of a KEK."""


def other_service() -> str:
    """OTHER_SERVICE_VARIABLE's service, or UNPROVISIONED_SERVICE: either way not the test service's KEK."""
    return os.environ.get(OTHER_SERVICE_VARIABLE) or UNPROVISIONED_SERVICE


def kek_exists(service: str) -> tuple[int, bool]:
    """hkdfguard_kek_exists(const char* service, int32_t* out_exists) on the library the verified
    Windows loader loaded: the library's status, and whether the KEK exists when it is 0."""
    from hkdfguard.native.interop._native import OK
    from hkdfguard.native.interop._windows import WindowsNativeLibraryLoader

    function = WindowsNativeLibraryLoader.load().hkdfguard_kek_exists
    function.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_int32)]
    function.restype = ctypes.c_int
    exists = ctypes.c_int32()
    status = int(function(service.encode("utf-8"), ctypes.byref(exists)))
    return status, status == OK and exists.value != 0


def windows_test_environment(default_service: str) -> tuple[str | None, str]:
    """Whether the installed Windows library reports the default test service provisioned and usable.
    ``(service, "")`` to run against it - also when the library can't answer, so that failure is
    reported - or ``(None, why)`` to skip."""
    from hkdfguard.native.interop import NativeStatus
    from hkdfguard.native.interop._windows import WindowsNativeLibraryLoader

    if not os.path.isfile(WindowsNativeLibraryLoader.installed_path()):
        return None, f"The native library is not installed at {WindowsNativeLibraryLoader.installed_path()}."
    try:
        status, exists = kek_exists(default_service)
    except Exception:
        return default_service, ""
    if status == 0 and exists:
        return default_service, ""
    if status in (0, NativeStatus.KEK_NOT_FOUND):
        return None, (f"The test KEK '{default_service}' is not provisioned. Run scripts/provision-windows-test-key.ps1 from an elevated PowerShell, "
                      f"or set {SERVICE_VARIABLE} to a provisioned service.")
    if status == NativeStatus.KEK_ACCESS_DENIED:
        return None, (f"The test KEK '{default_service}' exists, but this account may not use it. Add it to the HkdfGuardUsers group "
                      "(then sign out and in), or run the tests elevated.")
    return default_service, ""


def macos_installed_library() -> str | None:
    """The macOS install the loader would choose, or ``None`` when there is none."""
    from hkdfguard.native.interop import NativeLibraryNotFoundError
    from hkdfguard.native.interop._macos import MacOsNativeLibraryLoader
    from hkdfguard.native.interop._unix import probe

    try:
        return MacOsNativeLibraryLoader.choose_path(probe, os.path.expanduser("~")).path
    except NativeLibraryNotFoundError:
        return None


def macos_provisioning_tool() -> str | None:
    """The hkdfguard tool installed beside the library the macOS loader would choose, if any."""
    library = macos_installed_library()
    if library is None:
        return None
    tool = str(Path(library).with_name(MACOS_PROVISIONING_TOOL))
    return tool if os.path.isfile(tool) else None


def macos_kek_status(tool: str, service: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([tool, "status", "--service-name", service], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=60, check=False)


def macos_test_environment(default_service: str) -> tuple[str | None, str]:
    """Whether the default test service is provisioned, asked of the installed provisioning tool. The
    tool created the KEK, so it is on the keychain item's access list and never prompts; asking the
    library from this process would. ``(service, "")`` to run against it - also when the tool can't
    answer, so that failure is reported - or ``(None, why)`` to skip."""
    if macos_installed_library() is None:
        return None, "The macOS native library is not installed."
    tool = macos_provisioning_tool()
    if tool is None:
        return default_service, ""
    try:
        completed = macos_kek_status(tool, default_service)
    except (OSError, subprocess.TimeoutExpired):
        return default_service, ""
    output = completed.stdout + completed.stderr
    if completed.returncode == 0 and "kek: absent" in output:
        return None, (f"The test KEK '{default_service}' is not provisioned. Run {MACOS_PROVISIONING_TOOL} provision --service-name "
                      f"{default_service}, or set {SERVICE_VARIABLE} to a provisioned service.")
    return default_service, ""


@functools.cache
def provisioned_service() -> tuple[str | None, str]:
    """The service native integration tests run against, chosen once per process: SERVICE_VARIABLE if
    set; otherwise DEFAULT_TEST_SERVICE where the platform can tell, without prompting, that it is
    provisioned (Windows asks the installed library, macOS the provisioning tool). Linux has no such
    question, so there the service is only ever the one named in SERVICE_VARIABLE. ``(None, why)``
    when there is none."""
    explicit = os.environ.get(SERVICE_VARIABLE)
    if explicit:
        return explicit, ""
    if sys.platform == "win32":
        return windows_test_environment(DEFAULT_TEST_SERVICE)
    if sys.platform == "darwin":
        return macos_test_environment(DEFAULT_TEST_SERVICE)
    return None, (f"Set {SERVICE_VARIABLE} to a service provisioned with hkdfguard to run native integration tests. On a Linux TPM host, "
                  f"sudo scripts/provision-linux-test-key.sh provisions {DEFAULT_TEST_SERVICE}.")


def native_test_service() -> str:
    """The provisioned service, after its first native call has answered in time (await_native_access);
    skips the test when there is none."""
    name, reason = provisioned_service()
    if name is None:
        pytest.skip(reason)
    if sys.platform == "win32":
        raise_windows_working_set()
    await_native_access(name)
    return name


# --- The process's working set on Windows -------------------------------------------------------------
#
# The Windows library locks each session's key memory with VirtualLock (28 KiB a session, and 4 KiB
# more once per process) unless SessionUseVbsEnclave is set, and refuses a session with
# MEMORY_PROTECTION_FAILED (-118) when SessionRequireLockedMemory demands it and the lock fails. What
# VirtualLock may lock is bounded by the process's minimum working set, which Windows starts at about
# 200 KiB: a few sessions. The library leaves raising it to the host, so the tests, as the host, raise
# it once per process before their first session.

WINDOWS_SESSION_LOCK_BYTES = 28 * 1024
WINDOWS_PROCESS_LOCK_BYTES = 4 * 1024
WINDOWS_DEFAULT_MAX_SESSIONS = 8
WINDOWS_WRAPPED_SESSIONS_HELD = 32
"""Wrapped-key (native ephemeral) sessions the tests may hold at once, beyond SessionMaxSessions."""


def windows_max_sessions() -> int:
    """HKLM\\Software\\Policies\\HkdfGuard\\SessionMaxSessions, or the library's default of 8."""
    import winreg  # type: ignore[import-not-found,unused-ignore]

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WINDOWS_POLICY_KEY) as key:  # type: ignore[attr-defined,unused-ignore]
            value, kind = winreg.QueryValueEx(key, "SessionMaxSessions")  # type: ignore[attr-defined,unused-ignore]
    except FileNotFoundError:
        return WINDOWS_DEFAULT_MAX_SESSIONS
    return int(value) if kind == winreg.REG_DWORD and int(value) > 0 else WINDOWS_DEFAULT_MAX_SESSIONS  # type: ignore[attr-defined,unused-ignore]


@functools.cache
def raise_windows_working_set() -> None:
    """Raises this process's maximum, then minimum, working set by what the library locks for
    SessionMaxSessions plus WINDOWS_WRAPPED_SESSIONS_HELD sessions (SetProcessWorkingSetSizeEx),
    keeping the current limits' flags. Fails the test if Windows refuses. Windows only."""
    if sys.platform != "win32":
        return
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetProcessWorkingSetSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t),
                                                    ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetProcessWorkingSetSizeEx.restype = wintypes.BOOL
    kernel32.SetProcessWorkingSetSizeEx.argtypes = [wintypes.HANDLE, ctypes.c_size_t, ctypes.c_size_t, wintypes.DWORD]
    kernel32.SetProcessWorkingSetSizeEx.restype = wintypes.BOOL

    process = kernel32.GetCurrentProcess()
    minimum, maximum, flags = ctypes.c_size_t(), ctypes.c_size_t(), wintypes.DWORD()
    if not kernel32.GetProcessWorkingSetSizeEx(process, ctypes.byref(minimum), ctypes.byref(maximum), ctypes.byref(flags)):
        pytest.fail(f"GetProcessWorkingSetSizeEx failed: {ctypes.WinError(ctypes.get_last_error())}")
    extra = WINDOWS_PROCESS_LOCK_BYTES + WINDOWS_SESSION_LOCK_BYTES * (windows_max_sessions() + WINDOWS_WRAPPED_SESSIONS_HELD)
    # The maximum first: a minimum above the current maximum is refused.
    if not (kernel32.SetProcessWorkingSetSizeEx(process, minimum.value, maximum.value + extra, flags.value)
            and kernel32.SetProcessWorkingSetSizeEx(process, minimum.value + extra, maximum.value + extra, flags.value)):
        pytest.fail(f"SetProcessWorkingSetSizeEx could not raise the working set by {extra} bytes for the native library's locked "
                    f"session memory: {ctypes.WinError(ctypes.get_last_error())}")


# --- The first native call on macOS -------------------------------------------------------------------
#
# In the macOS library's legacy keychain mode the KEK's access list names the binary that created it
# (the provisioning tool), so the first call from any other binary - this Python - is answered with a
# keychain dialog in a logged-in session (click "Always Allow"), or with KEK_ACCESS_DENIED (-18) in a
# session without one. A dialog nobody answers blocks the call forever; await_native_access turns
# that into a failure that says so. Ported from hkdfguard-go's awaitNativeAccess.

NATIVE_CALL_TIMEOUT = 60.0
"""Seconds the first native call under the test service may take."""

_first_call_failures: dict[str, str | None] = {}
_first_call_lock = threading.Lock()


def generate_and_wrap(service: str) -> int:
    """hkdfguard_generate_and_wrap_dek under ``service``, through HkdfGuardNative: the library's
    status. A native call that needs the service's KEK and leaves no key behind in this process."""
    from hkdfguard.native.interop import HkdfGuardNative

    status, _ = HkdfGuardNative.generate_and_wrap_dek(service, bytearray(HkdfGuardNative.WRAPPED_MAX_LENGTH))
    return int(status)


def await_native_access(service: str, first_call: Callable[[str], object] = generate_and_wrap, *, timeout: float = NATIVE_CALL_TIMEOUT,
                        platform: str = sys.platform) -> None:
    """On macOS, makes the first native call under ``service`` in a worker thread with a deadline,
    once per process, and fails the test - and every later one under that service - with what to do
    if it hasn't returned, instead of hanging the run. What the call answers is left to each test.
    Elsewhere nothing prompts, so it does nothing."""
    if platform != "darwin":
        return
    with _first_call_lock:
        if service not in _first_call_failures:
            # A daemon thread, not an executor: a call stuck behind a dialog must not hold up the
            # interpreter's exit as well.
            worker = threading.Thread(target=_ignoring_errors, args=(first_call, service), name=f"first native call ({service})", daemon=True)
            worker.start()
            worker.join(timeout)
            _first_call_failures[service] = None if not worker.is_alive() else (
                f"The first native call under service '{service}' has not returned after {timeout:g} seconds. On macOS the KEK's keychain "
                "item is asking for access in a dialog: click \"Always Allow\" (a newly installed or updated Python asks once). In a "
                "session with no UI the library reports KEK_ACCESS_DENIED (-18) instead; run the tests from a logged-in session.")
        failure = _first_call_failures[service]
    if failure is not None:
        pytest.fail(failure)


def _ignoring_errors(call: Callable[[str], object], service: str) -> None:
    with contextlib.suppress(Exception):  # each test checks what the library answers; only the time matters here
        call(service)


# --- Directories for key files ------------------------------------------------------------------------


def long_path(path: Path) -> Path:
    """``path`` with every 8.3 short name expanded. hkdfguard_open_file refuses a short name anywhere
    in a path, and Windows can hand out %TEMP% - and so pytest's tmp_path - in short form (for example
    C:\\Users\\RUNNER~1\\... on GitHub-hosted runners)."""
    if sys.platform == "win32":
        buffer = ctypes.create_unicode_buffer(32_767)
        length = ctypes.WinDLL("kernel32", use_last_error=True).GetLongPathNameW(str(path), buffer, len(buffer))
        if 0 < length < len(buffer):
            return Path(buffer.value)
    return path


PRIVATE_ROOT_NAME = "hkdfguard-tests"


def untrusted_directory(directory: Path, uid: int) -> str | None:
    """Why the Linux native library would refuse a key file in ``directory``, or ``None`` if it
    wouldn't: every directory from it up to / must be a real directory, owned by root or ``uid``, and
    writable by neither its group nor other users - sticky or not, so nothing under /tmp, /var/tmp or
    /dev/shm passes."""
    current = Path(os.path.abspath(directory))
    while True:
        try:
            status = os.lstat(current)
        except OSError as error:
            return f"'{current}' can't be examined ({error.strerror})"
        if stat.S_ISLNK(status.st_mode):
            return f"'{current}' is a symbolic link"
        if not stat.S_ISDIR(status.st_mode):
            return f"'{current}' is not a directory"
        if status.st_uid not in (0, uid):
            return f"'{current}' is owned by uid {status.st_uid}, not root or uid {uid}"
        if status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            sticky = ", sticky, which does not make it trusted" if status.st_mode & stat.S_ISVTX else ""
            return f"'{current}' is writable by its group or by other users (mode {stat.S_IMODE(status.st_mode):04o}{sticky})"
        if current.parent == current:
            return None
        current = current.parent


def private_key_directory_root(environ: Mapping[str, str], uid: int, account_home: str) -> tuple[Path | None, str]:
    """Where key directories are made on Linux: ``$XDG_RUNTIME_DIR/hkdfguard-tests`` when
    XDG_RUNTIME_DIR is set and trusted, otherwise ``~/.cache/hkdfguard-tests`` (HOME, or
    ``account_home`` without it) - each created 0700 if missing and its whole chain checked with
    untrusted_directory - or ``(None, why)`` when neither will do."""
    candidates: list[tuple[str, str | None, tuple[str, ...]]] = [
        ("XDG_RUNTIME_DIR", environ.get("XDG_RUNTIME_DIR") or None, (PRIVATE_ROOT_NAME,)),
        ("HOME", environ.get("HOME") or account_home or None, (".cache", PRIVATE_ROOT_NAME)),
    ]
    reasons: list[str] = []
    for variable, value, beneath in candidates:
        if value is None:
            reasons.append(f"{variable} is not set")
            continue
        if not os.path.isabs(value):
            reasons.append(f"{variable} '{value}' is not an absolute path")
            continue
        base = Path(os.path.realpath(value))
        why = untrusted_directory(base, uid)
        if why is None:
            root = base.joinpath(*beneath)
            try:
                for depth in range(1, len(beneath) + 1):
                    base.joinpath(*beneath[:depth]).mkdir(mode=0o700, exist_ok=True)
            except OSError as error:
                why = f"'{root}' can't be created ({error.strerror})"
            else:
                why = untrusted_directory(root, uid)
                if why is None:
                    return root, ""
        reasons.append(f"{variable} ({value}): {why}")
    return None, ("No private directory for key files: the Linux native library refuses a key file under any directory its group or "
                  "other users can write, sticky or not (so nothing under /tmp, /var/tmp or /dev/shm), and " + "; ".join(reasons) + ".")


@contextmanager
def private_key_directory(environ: Mapping[str, str] | None = None) -> Iterator[Path]:
    """A new 0700 directory under private_key_directory_root, removed afterwards; skips the test when
    there is no such root. Linux (or another POSIX system) only."""
    if sys.platform == "win32":
        raise NotImplementedError("POSIX only.")
    import pwd

    uid = os.geteuid()
    try:
        account_home = pwd.getpwuid(uid).pw_dir
    except KeyError:
        account_home = ""
    root, reason = private_key_directory_root(os.environ if environ is None else environ, uid, account_home)
    if root is None:
        pytest.skip(reason)
    directory = Path(tempfile.mkdtemp(dir=root))  # mode 0700
    try:
        why = untrusted_directory(directory, uid)
        if why is not None:
            pytest.fail(f"The private key directory {directory} is not trusted: {why}.")
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def write_key_file(path: Path, contents: bytes) -> Path:
    """Writes a key file the way hkdfguard wrap does: readable and writable by its owner only (0600),
    whatever the process's umask, replacing any existing file's contents and mode. On Windows the
    file is given a protected ACL granting only this account, which the production security model
    requires. The Linux library
    refuses (ERR_FILE_UNTRUSTED, -39) a key file another account could rewrite, and an Ubuntu desktop
    session's umask of 002 would otherwise leave a Python-written file group-writable (0664)."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(contents)
    if sys.platform == "win32":
        _protect_windows_key_file(path)
    else:
        os.chmod(path, 0o600)  # the mode given to os.open applies only when it creates the file, and less the umask
    return path


def _protect_windows_key_file(path: Path) -> None:
    """The ACL hkdfguard wrap gives a key file on Windows: protected, nothing inherited, and granting
    this account read, write and delete only (in POSIX terms, 0600)."""
    icacls = os.path.join(os.environ["SYSTEMROOT"], "System32", "icacls.exe")
    subprocess.run([icacls, str(path), "/inheritance:r", "/grant:r", f"*{current_user_sid()}:(R,W,D)"],
                   capture_output=True, check=True)


# --- Key files from the installed library and its hkdfguard command ---------------------------------

HKDFGUARD_TOOL_TIMEOUT = 60.0
"""Seconds the hkdfguard command may take."""


def hkdfguard_tool() -> str | None:
    """The hkdfguard command installed with the native library, or ``None`` where it can't be found."""
    if sys.platform == "darwin":
        return macos_provisioning_tool()
    if sys.platform == "win32":
        from hkdfguard.native.interop._win32 import program_files_directory

        tool = os.path.join(program_files_directory(), "HkdfGuard", "v1", "hkdfguard.exe")
        return tool if os.path.isfile(tool) else None
    return "/usr/bin/hkdfguard" if os.path.isfile("/usr/bin/hkdfguard") else None


def require_wrapped_keys() -> None:
    """Skips the test unless the installed library exports the wrapped-key functions (0.9.4 or later)."""
    from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities

    if NativeCapabilities.WRAPPED not in HkdfGuardNative.capabilities():
        pytest.skip(f"{HkdfGuardNative.library_path()} doesn't export the wrapped-key functions (ADR-0005).")


def new_payload(service: str) -> bytes:
    """A fresh DEK the library generates, wrapped under ``service``'s KEK."""
    from hkdfguard.native.interop import HkdfGuardNative, NativeStatus

    buffer = bytearray(HkdfGuardNative.WRAPPED_MAX_LENGTH)
    status, written = HkdfGuardNative.generate_and_wrap_dek(service, buffer)
    assert status == NativeStatus.OK, f"generate_and_wrap_dek: {status!r} ({HkdfGuardNative.describe(status)})"
    return bytes(buffer[:written])


def new_key_file(directory: Path, service: str) -> str:
    """A key file holding a DEK the library generates, written as hkdfguard wrap writes one."""
    return str(write_key_file(directory / f"{uuid.uuid4().hex}.key", new_payload(service)))


def run_hkdfguard(arguments: list[str], stdin: bytes) -> None:
    """Runs the hkdfguard command with ``stdin`` as its standard input; a missing command or a
    non-zero exit fails the test: the native suite must run in full."""
    tool = hkdfguard_tool()
    if tool is None:
        pytest.fail("The hkdfguard command was not found beside the installed native library; it is installed with the library's package.")
    completed = subprocess.run([tool, *arguments], input=stdin, capture_output=True, timeout=HKDFGUARD_TOOL_TIMEOUT, check=False)
    assert completed.returncode == 0, (f"hkdfguard {arguments[0]} exited {completed.returncode}: "
                                       f"{completed.stdout.decode(errors='replace')}{completed.stderr.decode(errors='replace')}")


def wrap_dek(directory: Path, service: str, dek: bytes) -> str:
    """Delivers ``dek`` into a new key file with ``hkdfguard wrap --dek-stdin``, as a pipeline does."""
    path = str(directory / f"{uuid.uuid4().hex}.key")
    run_hkdfguard(["wrap", "--key-file-path", path, "--service-name", service, "--dek-stdin"], base64.b64encode(dek))
    return path


def protect_secret(directory: Path, service: str, secret_name: str, secret: str) -> str:
    """Writes ``secret`` into a new protected-secret file with ``hkdfguard protect --secret-stdin``, as
    an operator does for a certificate password (Linux only)."""
    path = str(directory / f"{secret_name}-{uuid.uuid4().hex}.secret")
    run_hkdfguard(["protect", "--service-name", service, "--secret-name", secret_name, "--secret-stdin", "--key-file-path", path],
                  secret.encode())
    return path


def wrap_from(directory: Path, service: str, write_dek: Callable[[IO[bytes]], None]) -> str:
    """Delivers a DEK into a new key file as a pipeline does: ``write_dek`` writes it to the standard
    input of ``hkdfguard wrap --dek-stdin`` (a pipe opened unbuffered, as the README says), which is
    then closed. A missing command or a non-zero exit fails the test."""
    tool = hkdfguard_tool()
    if tool is None:
        pytest.fail("The hkdfguard command was not found beside the installed native library; it is installed with the library's package.")
    path = str(directory / f"{uuid.uuid4().hex}.key")
    with subprocess.Popen([tool, "wrap", "--key-file-path", path, "--service-name", service, "--dek-stdin"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0) as wrap:
        assert wrap.stdin is not None
        try:
            write_dek(wrap.stdin)
        finally:
            wrap.stdin.close()
        output, _ = wrap.communicate(timeout=HKDFGUARD_TOOL_TIMEOUT)
    assert wrap.returncode == 0, f"hkdfguard wrap exited {wrap.returncode}: {output.decode(errors='replace')}"
    return path


def new_pre_094_key_file(directory: Path, service: str) -> str:
    """A key file in the layout hkdfguard wrote before 0.9.4 added dek_created_at: the same payload
    with those 8 bytes taken out. They sit at offset 77 on macOS (after the 32-byte fingerprint,
    suite byte, 32-byte salt and 12-byte nonce), at 40 on Windows (after the version, provider type,
    reserved, key id and 32-byte salt), and at 48 + key_id_len on Linux."""
    payload = new_payload(service)
    if sys.platform == "darwin":
        created_at = 32 + 1 + 32 + 12
    elif sys.platform == "win32":
        created_at = 1 + 1 + 2 + 4 + 32
    else:
        created_at = 48 + int.from_bytes(payload[2:4], "little")  # key_id_len
    return str(write_key_file(directory / f"{uuid.uuid4().hex}.key", payload[:created_at] + payload[created_at + 8:]))


# --- Key file roots (native-integration-v1 §14.4) ---------------------------------------------------
#
# Every library reads key files only beneath its policy's key file roots (FILE_OUTSIDE_ROOTS, -40,
# otherwise). Linux: /var/lib/hkdfguard/keys/<user>-tests, which scripts/provision-linux-test-key.sh
# creates, owned by the test account. macOS: ~/.hkdfguard/python-tests, inside the development-mode
# root (a Mac with a policy installed must list ~/.hkdfguard in KeyFileRoots). Windows:
# <first root>\<user>-tests (by default C:\HkdfGuardKeys\<user>-tests), which
# scripts/provision-windows-test-key.ps1 creates.

LINUX_KEY_ROOT = "/var/lib/hkdfguard/keys"
"""A default key file root of the Linux library, which its packages create."""
MACOS_KEY_ROOT_UNDER_HOME = ".hkdfguard"
"""The macOS library's development key file root, under the account's home."""
MACOS_TEST_FOLDER_NAME = "python-tests"
WINDOWS_DEFAULT_KEY_ROOT_NAME = "HkdfGuardKeys"
WINDOWS_POLICY_KEY = r"Software\Policies\HkdfGuard"
KEY_FILE_ROOTS_VARIABLE = "HKDFGUARD_TEST_KEY_FILE_ROOTS"
"""Set to 1 on a Linux or macOS host whose library enforces key file roots, to run the test that a
key file outside every root is refused. Never decided from the library's answer, which can't tell a
build without roots from a broken one. Windows always enforces roots."""


def _account_name() -> str:
    if sys.platform == "win32":
        return os.environ.get("USERNAME") or "user"
    import pwd

    return pwd.getpwuid(os.geteuid()).pw_name


def windows_key_file_roots() -> tuple[list[str] | None, str]:
    """The key file roots the Windows library reads: HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths,
    each entry trimmed, '/' read as '\\' and trailing separators dropped, as the library reads them;
    or, when the value is absent, %SystemDrive%\\HkdfGuardKeys. ``(None, why)`` when the value is not
    a REG_MULTI_SZ of at least one folder: the library then refuses every key file (POLICY_INVALID)."""
    import winreg  # type: ignore[import-not-found,unused-ignore]

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WINDOWS_POLICY_KEY) as key:  # type: ignore[attr-defined,unused-ignore]
            value, kind = winreg.QueryValueEx(key, "KeyRootPaths")  # type: ignore[attr-defined,unused-ignore]
    except FileNotFoundError:
        windows = os.environ.get("SYSTEMROOT", "C:\\Windows")
        drive = windows[:3].upper() if len(windows) >= 3 and windows[1] == ":" else "C:\\"
        return [drive + WINDOWS_DEFAULT_KEY_ROOT_NAME], ""
    if kind != winreg.REG_MULTI_SZ:  # type: ignore[attr-defined,unused-ignore]
        return None, f"HKLM\\{WINDOWS_POLICY_KEY}\\KeyRootPaths is not a REG_MULTI_SZ, so the library refuses every key file (POLICY_INVALID)"
    roots = [entry.strip().replace("/", "\\").rstrip("\\") for entry in value]
    roots = [root for root in roots if root]
    if not roots:
        return None, f"HKLM\\{WINDOWS_POLICY_KEY}\\KeyRootPaths lists no folder, so the library refuses every key file (POLICY_INVALID)"
    return roots, ""


@functools.cache
def key_file_root() -> tuple[Path | None, str]:
    """The folder this platform's test key file folders go in, or ``(None, why)`` when there is none
    (Linux and Windows only: on macOS it is created on first use)."""
    if sys.platform == "darwin":
        import pwd

        folder = Path(pwd.getpwuid(os.geteuid()).pw_dir)  # the account database, as the library reads it
        for part in (MACOS_KEY_ROOT_UNDER_HOME, MACOS_TEST_FOLDER_NAME):
            folder /= part
            if not folder.exists():
                folder.mkdir(mode=0o700)
        return folder, ""
    if sys.platform == "win32":
        remedy = "run scripts/provision-windows-test-key.ps1 from an elevated PowerShell, as the account that runs the tests"
        roots, problem = windows_key_file_roots()
        if roots is None:
            return None, f"{problem}; {remedy}."
        folder = Path(roots[0]) / f"{_account_name()}-tests"
        if not folder.is_dir():
            return None, (f"'{folder}' does not exist: the Windows library reads key files only beneath its key file roots (KeyRootPaths; by "
                          f"default %SystemDrive%\\{WINDOWS_DEFAULT_KEY_ROOT_NAME}), and only an administrator can make a folder there; {remedy}.")
        return folder, ""
    remedy = "run sudo scripts/provision-linux-test-key.sh from the account that runs the tests"
    folder = Path(LINUX_KEY_ROOT) / f"{_account_name()}-tests"
    try:
        owner = os.lstat(folder).st_uid
    except FileNotFoundError:
        return None, f"'{folder}' does not exist: the Linux library reads key files only beneath its key file roots; {remedy}."
    if owner != os.geteuid():
        return None, f"'{folder}' is owned by uid {owner}, not this user (uid {os.geteuid()}); {remedy}."
    why = untrusted_directory(folder, os.geteuid())
    if why is not None:
        return None, f"{why}; {remedy}."
    return folder, ""


@contextmanager
def key_file_directory() -> Iterator[Path]:
    """A new, empty folder beneath this platform's key file root (key_file_root), private (0700)
    on Linux and macOS, removed afterwards; skips the test when there is no root."""
    root, reason = key_file_root()
    if root is None:
        pytest.skip(reason)
    directory = Path(tempfile.mkdtemp(prefix="hkdfguard-", dir=root))  # mode 0700
    try:
        if sys.platform == "linux":
            why = untrusted_directory(directory, os.geteuid())
            if why is not None:
                pytest.fail(f"The key file directory {directory} is not trusted: {why}.")
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


@contextmanager
def outside_key_roots_directory(tmp_path: Path) -> Iterator[Path]:
    """A trusted folder beneath no key file root, where a library that enforces roots refuses a key
    file with FILE_OUTSIDE_ROOTS (-40). Skips the test unless KEY_FILE_ROOTS_VARIABLE is 1 (on Linux
    and macOS), or (on Windows) when the temporary folder is itself beneath a root. On Linux,
    private_key_directory; elsewhere ``tmp_path`` (on Windows, in long form)."""
    if sys.platform != "win32" and os.environ.get(KEY_FILE_ROOTS_VARIABLE) != "1":
        pytest.skip(f"Set {KEY_FILE_ROOTS_VARIABLE}=1 on a host whose native library enforces key file roots.")
    if sys.platform == "linux":
        with private_key_directory() as directory:
            yield directory
        return
    directory = long_path(tmp_path)
    if sys.platform == "win32":
        roots, problem = windows_key_file_roots()
        if roots is None:
            pytest.skip(problem)
        text = str(directory).lower()
        inside = next((root for root in roots if text == root.lower() or text.startswith(root.lower() + "\\")), None)
        if inside is not None:
            pytest.skip(f"The temporary folder '{directory}' is beneath the key file root '{inside}'.")
    yield directory


# --- Key files the native tests share ---------------------------------------------------------------
#
# The library keeps a key file's session until its idle timeout, and a process may hold only the
# policy's [session] max_sessions (by default 8) at once. Every package's native tests run in one
# pytest process, so every test that opens a key file successfully opens one of these few, made on
# first use (a skipped test creates nothing) in one folder beneath the key file root, removed at exit.

_shared_lock = threading.Lock()
_shared_directory: Path | None = None
_shared_files: dict[str, str] = {}


def shared_key_file(name: str, create: Callable[[Path], str]) -> str:
    """The process's key file called ``name``, made by ``create(directory)`` the first time it is
    asked for. Skips the test when there is no key file root (key_file_root)."""
    global _shared_directory  # noqa: PLW0603 - one folder per process, shared by every package's tests
    with _shared_lock:
        if name not in _shared_files:
            if _shared_directory is None:
                root, reason = key_file_root()
                if root is None:
                    pytest.skip(reason)
                _shared_directory = Path(tempfile.mkdtemp(prefix="hkdfguard-shared-", dir=root))  # mode 0700
                atexit.register(shutil.rmtree, _shared_directory, True)
            _shared_files[name] = create(_shared_directory)
        return _shared_files[name]


def shared_fresh_key_file(service: str, algorithm: object) -> str:
    """The process's key file holding a fresh DEK, for use under ``algorithm`` (an AeadAlgorithm) only."""
    return shared_key_file(f"fresh-{service}-{getattr(algorithm, 'name', algorithm)}", lambda directory: new_key_file(directory, service))


# --- Folders TrustedFile accepts ------------------------------------------------------------------


@functools.cache
def current_user_sid() -> str:
    """The SID of the account running the tests, as whoami reports it. Windows only."""
    whoami = os.path.join(os.environ["SYSTEMROOT"], "System32", "whoami.exe")
    output = subprocess.run([whoami, "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True).stdout.strip()
    sid = output.rsplit(",", 1)[1].strip('"')  # "DOMAIN\name","S-1-5-21-..."
    assert sid.startswith("S-1-"), output
    return sid


def current_user_trust() -> KeyFileTrust:
    """A KeyFileTrust naming the account running the tests - its SID on Windows, its effective uid and
    gid on Linux and macOS - which owns, and may modify, the folders trusted_directory makes."""
    from hkdfguard.securefile import KeyFileTrust

    if sys.platform == "win32":
        return KeyFileTrust(windows_principals=[current_user_sid()])
    return KeyFileTrust(unix_user_ids=[os.geteuid()], unix_group_ids=[os.getegid()])


@contextmanager
def trusted_directory() -> Iterator[Path]:
    """A new, empty folder that TrustedFile accepts under current_user_trust (and
    refuse under KeyFileTrust.ADMINISTRATORS_ONLY, unless the tests run as root), removed afterwards.

    On Windows, a folder under the user's temp folder, named by its long path - Windows may report the
    temp folder by an 8.3 short name, which trusted files are never read through - and made with
    os.mkdir's default mode, so it inherits the temp folder's permissions: tempfile.mkdtemp's (and
    pytest's tmp_path's) 0o700 gives it a protected DACL with an OWNER RIGHTS entry, which the checks
    refuse like any other principal they don't trust. Elsewhere, private_key_directory (which skips
    the test when there is no private root)."""
    if sys.platform != "win32":
        with private_key_directory() as directory:
            yield directory
        return

    directory = long_path(Path(tempfile.gettempdir())) / f"hkdfguard-files-{uuid.uuid4().hex}"
    directory.mkdir()
    try:
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)
