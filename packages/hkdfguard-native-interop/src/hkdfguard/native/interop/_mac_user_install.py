"""The opt-in for the macOS per-user install."""

from __future__ import annotations

import sys


def allow_mac_user_install() -> None:
    """Lets this process load the HkdfGuard native library from the per-user install on macOS,
    ``~/.hkdfguard/v1``, when there is no system-wide one at
    ``/Library/Application Support/HkdfGuard/v1``. Without it, a per-user install is refused with
    :class:`~hkdfguard.native.interop.NativeLibraryNotFoundError`.

    For developer machines. The library is verified by its path and then loaded by it, so in a folder
    the user can write, another process of the same user could swap in a library of its own between the
    two - one that would be handed every DEK - or leave a genuine but older release there. Production
    hosts install system-wide, where only root can write.

    Call it before the library is first used: before the first key is opened, or
    :class:`~hkdfguard.native.interop.NativeProcessHardening`. It does nothing on Windows and Linux,
    which have no per-user install, and changes nothing where the system-wide install is there.

    :raises RuntimeError: on macOS, the library is already loaded, and this wasn't called before it was
    """
    if sys.platform != "darwin":
        return
    from hkdfguard.native.interop._macos import MacOsNativeLibraryLoader  # noqa: PLC0415 - macOS only

    MacOsNativeLibraryLoader.allow_user_install()
