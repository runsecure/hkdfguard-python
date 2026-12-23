"""Room for the native library's locked session memory on Windows."""

from __future__ import annotations

import ctypes
import sys
from ctypes import POINTER, c_int, c_size_t, c_uint32, c_void_p
from typing import Any, Final


class NativeSessionMemory:
    """Reserves what the Windows native library locks for its sessions, so opening a key doesn't fail
    with ``MEMORY_PROTECTION_FAILED`` (-118).

    The Windows library locks each session's keys into RAM with ``VirtualLock``: 28 KiB a session
    (each key file, and each native ephemeral key), and 4 KiB more once per process. Windows bounds
    what a process may lock by its minimum working set, which starts at 200 KiB - about six sessions
    in a process that locks nothing else, fewer than the default ``SessionMaxSessions`` of 8. The
    library never raises it itself, and under the default ``SessionRequireLockedMemory`` of 1 the
    session past what fits is refused::

        from hkdfguard.native.interop import NativeSessionMemory

        NativeSessionMemory.reserve(8 + 2)   # SessionMaxSessions, plus the native ephemeral keys held at once

    Call it once, early in startup, before the first key ring is built. A process that holds no more
    than two or three keys at once doesn't need it. Count every session the process holds at once:
    each key file once per identity that uses it (up to ``SessionMaxSessions``, 8 by default, at
    most 64), plus each native ephemeral key it holds (up to ``SessionMaxWrappedSessions``, 16 by
    default, at most 256). Add room for anything else the process locks.

    On Linux and macOS it does nothing. There the library locks with ``mlock``, bounded by the
    process's ``RLIMIT_MEMLOCK``, which the service's configuration sets (``LimitMEMLOCK=`` in a
    systemd unit), not the process.
    """

    SESSION_BYTES: Final = 28 * 1024
    """What the Windows library locks for one session."""

    PROCESS_BYTES: Final = 4 * 1024
    """What the Windows library locks once per process, for its own keys."""

    MAX_SESSIONS: Final = 64 + 256
    """The most sessions a process can hold: the policy ceilings of SessionMaxSessions and SessionMaxWrappedSessions."""

    @staticmethod
    def bytes_for(sessions: int) -> int:
        """What the Windows library locks for ``sessions`` sessions held at once: 4 KiB plus 28 KiB each.

        :raises TypeError: ``sessions`` isn't an ``int``
        :raises ValueError: ``sessions`` is less than 1 or more than :attr:`MAX_SESSIONS`
        """
        if isinstance(sessions, bool) or not isinstance(sessions, int):
            raise TypeError("sessions must be an int.")
        if not 1 <= sessions <= NativeSessionMemory.MAX_SESSIONS:
            raise ValueError(f"sessions must be 1 to {NativeSessionMemory.MAX_SESSIONS}, not {sessions}.")
        return NativeSessionMemory.PROCESS_BYTES + NativeSessionMemory.SESSION_BYTES * sessions

    @staticmethod
    def reserve(sessions: int, *, _kernel32: Any = None, _platform: str = sys.platform) -> None:
        """On Windows, raises this process's maximum and then minimum working set by
        :meth:`bytes_for` ``(sessions)`` (``SetProcessWorkingSetSizeEx``). Each limit stays the kind it
        was: soft, as by default - Windows doesn't hold the process to it, and only locked pages are
        guaranteed to stay in RAM - or hard, if the process or its job set one, which is raised but
        never cleared. Each call adds to what earlier calls reserved. Elsewhere it does nothing.

        Raising the working set needs the "Increase a process working set" right
        (``SeIncreaseWorkingSetPrivilege``), which Windows grants to Users by default.

        :param sessions: the sessions the process holds at once: key files per identity, plus native
            ephemeral keys
        :param _kernel32: for this package's tests only, not public API - the kernel32 to call
        :param _platform: for this package's tests only, not public API - the platform to act for
        :raises TypeError: ``sessions`` isn't an ``int``
        :raises ValueError: ``sessions`` is less than 1 or more than :attr:`MAX_SESSIONS`
        :raises OSError: Windows refused to read or raise the working set
        """
        more = NativeSessionMemory.bytes_for(sessions)
        if _platform != "win32":
            return
        kernel32 = _kernel32 if _kernel32 is not None else _windows_kernel32()
        process = kernel32.GetCurrentProcess()
        minimum, maximum, flags = ctypes.c_size_t(), ctypes.c_size_t(), ctypes.c_uint32()
        if not kernel32.GetProcessWorkingSetSizeEx(process, ctypes.byref(minimum), ctypes.byref(maximum), ctypes.byref(flags)):
            raise _last_error("GetProcessWorkingSetSizeEx")
        limits = _same_limits(flags.value)
        # The maximum first: a minimum above the maximum is refused.
        if not kernel32.SetProcessWorkingSetSizeEx(process, minimum.value, maximum.value + more, limits):
            raise _last_error("SetProcessWorkingSetSizeEx")
        if not kernel32.SetProcessWorkingSetSizeEx(process, minimum.value + more, maximum.value + more, limits):
            error = _last_error("SetProcessWorkingSetSizeEx")
            # Put the maximum back, so a refused call changes nothing.
            kernel32.SetProcessWorkingSetSizeEx(process, minimum.value, maximum.value, flags.value)
            raise error


_QUOTA_LIMITS_HARDWS_MIN_ENABLE: Final = 0x1
_QUOTA_LIMITS_HARDWS_MIN_DISABLE: Final = 0x2
_QUOTA_LIMITS_HARDWS_MAX_ENABLE: Final = 0x4
_QUOTA_LIMITS_HARDWS_MAX_DISABLE: Final = 0x8


def _same_limits(flags: int) -> int:
    """The flags that keep each limit the kind GetProcessWorkingSetSizeEx reported - hard or soft -
    and soft where it reported neither, as Windows' default is."""
    minimum = flags & (_QUOTA_LIMITS_HARDWS_MIN_ENABLE | _QUOTA_LIMITS_HARDWS_MIN_DISABLE)
    maximum = flags & (_QUOTA_LIMITS_HARDWS_MAX_ENABLE | _QUOTA_LIMITS_HARDWS_MAX_DISABLE)
    if minimum not in (_QUOTA_LIMITS_HARDWS_MIN_ENABLE, _QUOTA_LIMITS_HARDWS_MIN_DISABLE):
        minimum = _QUOTA_LIMITS_HARDWS_MIN_DISABLE
    if maximum not in (_QUOTA_LIMITS_HARDWS_MAX_ENABLE, _QUOTA_LIMITS_HARDWS_MAX_DISABLE):
        maximum = _QUOTA_LIMITS_HARDWS_MAX_DISABLE
    return minimum | maximum


def _windows_kernel32() -> Any:
    """System32's kernel32, with the working-set functions' signatures. Windows only."""
    from hkdfguard.native.interop._win32 import _kernel32  # noqa: PLC0415 - only this platform's binding

    kernel32 = _kernel32()
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = c_void_p
    kernel32.GetProcessWorkingSetSizeEx.argtypes = [c_void_p, POINTER(c_size_t), POINTER(c_size_t), POINTER(c_uint32)]
    kernel32.GetProcessWorkingSetSizeEx.restype = c_int
    kernel32.SetProcessWorkingSetSizeEx.argtypes = [c_void_p, c_size_t, c_size_t, c_uint32]
    kernel32.SetProcessWorkingSetSizeEx.restype = c_int
    return kernel32


def _last_error(function: str) -> OSError:
    """The OSError for ``function``'s failure, from the thread's last Windows error."""
    message = f"{function} could not raise the working set for the native library's locked session memory"
    if sys.platform != "win32":
        return OSError(message + ".")
    error = ctypes.WinError(ctypes.get_last_error())
    return OSError(error.errno, f"{message}: {error.strerror}", None, error.winerror)
