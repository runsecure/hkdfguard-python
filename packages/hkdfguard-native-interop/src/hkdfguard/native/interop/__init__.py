"""The ctypes layer over the platform's native HkdfGuard library: the verified loaders (a library is
only ever loaded from its one installed location, after its location, signature and dependencies are
checked), :class:`HkdfGuardNative` over its functions, every status code the library returns and what it means, opt-in process hardening, and on Windows
the working set the library's locked session memory needs."""

from hkdfguard.native.interop._api import NativeCapabilities
from hkdfguard.native.interop._hardening import NativeProcessHardening, ProcessHardeningOptions
from hkdfguard.native.interop._hkdfguard_native import HkdfGuardNative
from hkdfguard.native.interop._mac_user_install import allow_mac_user_install
from hkdfguard.native.interop._native import NativeLibraryNotFoundError
from hkdfguard.native.interop._session_memory import NativeSessionMemory
from hkdfguard.native.interop._status import NativeStatus, describe_status

__all__ = [
    "HkdfGuardNative",
    "NativeCapabilities",
    "NativeLibraryNotFoundError", "NativeProcessHardening", "NativeSessionMemory", "NativeStatus", "ProcessHardeningOptions",
    "allow_mac_user_install",
    "describe_status",
]
