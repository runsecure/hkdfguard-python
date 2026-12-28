"""A new random key, generated straight into the ``bytearray`` that holds it."""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from typing import Final

from hkdfguard.abstractions import ArrayUtility

_LOAD_LIBRARY_SEARCH_SYSTEM32: Final = 0x800
_BCRYPT_USE_SYSTEM_PREFERRED_RNG: Final = 0x2


def random_key(length: int) -> bytearray:
    """``length`` random bytes from the operating system's generator, in a new ``bytearray`` they are
    written to directly: ``os.urandom`` returns an immutable ``bytes``, whose copy of a key can never
    be zeroed. On Windows, ``BCryptGenRandom`` (``bcrypt.dll`` from System32 only); elsewhere a read
    from ``/dev/urandom`` into the buffer. Where neither is available - no ``/dev`` in a chroot, say
    - the bytes come from ``os.urandom`` and are copied in, as they always were.

    :raises OSError: the generator failed
    """
    key = bytearray(length)
    try:
        if sys.platform == "win32":
            filled = _fill_windows(key)
        else:
            filled = _fill_posix(key)
        if not filled:
            key[:] = os.urandom(length)
    except BaseException:
        ArrayUtility.zero_memory(key)
        raise
    return key


def _fill_posix(key: bytearray) -> bool:
    try:
        device = os.open("/dev/urandom", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        if not stat.S_ISCHR(os.fstat(device).st_mode):
            return False
        with open(device, "rb", buffering=0, closefd=False) as source, memoryview(key) as view:
            filled = 0
            while filled < len(view):
                count = source.readinto(view[filled:])
                if not count:
                    raise OSError("/dev/urandom ended before the key was filled.")
                filled += count
        return True
    finally:
        os.close(device)


def _fill_windows(key: bytearray) -> bool:  # pragma: no cover - Windows only
    if not key:
        return True
    try:
        bcrypt = ctypes.WinDLL("bcrypt.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)  # type: ignore[attr-defined,unused-ignore]
    except OSError:
        return False
    generate = bcrypt.BCryptGenRandom
    generate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    generate.restype = ctypes.c_long
    buffer = (ctypes.c_char * len(key)).from_buffer(key)
    try:
        status = generate(None, buffer, len(key), _BCRYPT_USE_SYSTEM_PREFERRED_RNG)
    finally:
        del buffer  # releases the export, so the caller can zero or resize the bytearray
    if status != 0:
        raise OSError(f"BCryptGenRandom failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}.")
    return True
