"""The shared surface over every platform's native HkdfGuard library, and the ctypes calls into it."""

from __future__ import annotations

import ctypes
import platform
import sys
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from enum import Enum
from typing import Any, ClassVar, Final

from hkdfguard.native.interop._status import NativeStatus, describe_status

OK: Final = int(NativeStatus.OK)
"""The call succeeded - the same on every platform, as is every status code (see :class:`NativeStatus`)."""


class NativeLibraryNotFoundError(OSError):
    """The platform's native HkdfGuard library is not installed where it is loaded from. The message
    names the location(s); the library is never searched for anywhere else."""


class CpuArchitecture(Enum):
    X64 = "X64"
    X86 = "X86"
    ARM64 = "ARM64"
    ARM = "ARM"
    OTHER = "OTHER"

    @staticmethod
    def current() -> CpuArchitecture:
        """This interpreter's architecture - X64 under Rosetta or x64 emulation, even on an ARM machine."""
        machine = platform.machine().lower()
        if machine in ("amd64", "x86_64"):
            return CpuArchitecture.X64 if ctypes.sizeof(ctypes.c_void_p) == 8 else CpuArchitecture.X86
        if machine in ("arm64", "aarch64"):
            return CpuArchitecture.ARM64 if ctypes.sizeof(ctypes.c_void_p) == 8 else CpuArchitecture.ARM
        if machine in ("x86", "i386", "i486", "i586", "i686"):
            return CpuArchitecture.X86
        if machine.startswith("arm"):
            return CpuArchitecture.ARM
        return CpuArchitecture.OTHER


class AbstractNativeLibrary(ABC):
    """A platform's native HkdfGuard library. Its functions are identical in shape across platforms,
    and so are their status codes: the native header's HKDFGUARD_ERR_* table is shared number for
    number by the Windows, Linux and macOS libraries (see :class:`NativeStatus`)."""

    PLATFORM: ClassVar[str] = ""
    """The ``sys.platform`` value whose status descriptions this binding gives; empty for the shared ones."""

    HARDEN_REQUIRE_PROTECTED_SIGNATURE: Final = 0x1
    """hkdfguard_harden_process_with_flags' HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: fail unless
    no other process of the same user can debug or inject into this one. Same bit on every platform."""

    def describe_status(self, status: int) -> str | None:
        """What a non-OK status means, for error messages - or ``None`` when the code is unknown: the
        platform's own text where it has one, otherwise the meaning every platform shares."""
        return describe_status(status, self.PLATFORM)

    @abstractmethod
    def harden_process(self, flags: int) -> int:
        """Makes this process's memory harder to recover, through hkdfguard_harden_process_with_flags -
        on every platform: no crash dumps of its memory, and no debugger attach or memory reads by
        other processes of the same user. What that takes differs per platform; see
        ``NativeProcessHardening``.

        :param flags: a bitwise OR of the HARDEN_* flags, or 0
        :returns: :data:`OK` on success, or a negative error code: ``PROCESS_HARDENING_FAILED``, or
            ``INVALID_ARGUMENT`` for an unknown flag
        """


class NativeFunctions:
    """The native functions, bound through ctypes - identical on every platform::

        int hkdfguard_harden_process_with_flags(unsigned int flags);
    """

    def __init__(self, library: Any) -> None:
        self._harden = self._bind(library, "hkdfguard_harden_process_with_flags", [ctypes.c_uint])

    @staticmethod
    def _bind(library: Any, name: str, argtypes: list[Any]) -> Callable[..., int]:
        try:
            function = getattr(library, name)
        except AttributeError:
            raise RuntimeError(f"The HkdfGuard native library has no '{name}' export.") from None
        function.argtypes = argtypes
        function.restype = ctypes.c_int
        return function  # type: ignore[no-any-return]

    def harden_process(self, flags: int) -> int:
        return self._harden(ctypes.c_uint(flags))


class BoundNativeLibrary(AbstractNativeLibrary):
    """A binding that loads its platform's library and binds :class:`NativeFunctions` on first call. A
    failed bind (library missing, or refused by verification) isn't cached, so a fixed installation
    is picked up on the next call."""

    def __init__(self) -> None:
        self._functions: NativeFunctions | None = None
        self._lock = threading.Lock()

    @abstractmethod
    def _bind(self) -> NativeFunctions:
        """Loads (and verifies) the platform's library and binds its functions."""

    def load(self) -> None:
        """Loads, verifies and binds the library now, rather than on the first call.

        :raises NativeLibraryNotFoundError: the library is not installed
        :raises PermissionError: the library, or where it is installed, failed verification
        """
        self._bound()

    def _bound(self) -> NativeFunctions:
        with self._lock:
            if self._functions is None:
                self._functions = self._bind()
            return self._functions

    def harden_process(self, flags: int) -> int:
        return self._bound().harden_process(flags)


_library_lock = threading.Lock()
_library: AbstractNativeLibrary | None = None


def resolve_library(platform_name: str) -> AbstractNativeLibrary:
    """The binding for ``platform_name`` (a ``sys.platform`` value). Binding loads nothing yet: each
    binding loads and verifies its native library on its first call.

    :raises NotImplementedError: there is no native library for this platform
    """
    if platform_name == "win32":
        from hkdfguard.native.interop._windows import WindowsNativeLibrary  # noqa: PLC0415 - only this platform's binding
        return WindowsNativeLibrary()
    if platform_name.startswith("linux"):
        from hkdfguard.native.interop._linux import LinuxNativeLibrary  # noqa: PLC0415 - only this platform's binding
        return LinuxNativeLibrary()
    if platform_name == "darwin":
        from hkdfguard.native.interop._macos import MacOsNativeLibrary  # noqa: PLC0415 - only this platform's binding
        return MacOsNativeLibrary()
    raise NotImplementedError(f"hkdfguard-native-interop has no native library for '{platform_name}'.")


def native_library() -> AbstractNativeLibrary:
    """This platform's binding, resolved once per process."""
    global _library  # noqa: PLW0603 - one binding per process, as in every port
    with _library_lock:
        if _library is None:
            _library = resolve_library(sys.platform)
        return _library
