"""Which filesystem a path is on, and whether the owner and mode it shows there can be relied on.

Every other check reads what the filesystem reports. On a network filesystem another machine decides
who may write a file; a FUSE filesystem's daemon, which an ordinary user can run, makes up every
owner and mode; and a macOS volume can be mounted with ownership ignored, or by a user from an image
of their own making.
"""

from __future__ import annotations

import ctypes
import errno
import functools
import os
import platform
import struct
import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

FUSE_MAGIC: Final = 0x65735546
"""FUSE_SUPER_MAGIC (``linux/magic.h``): statfs's ``f_type`` for every FUSE filesystem, and for virtiofs."""

LINUX_NETWORK: Final = {
    0x6969: "nfs", 0x517B: "smb", 0xFF534D42: "cifs", 0xFE534D42: "smb2", 0x01021997: "9p", 0x00C36400: "ceph", 0x5346414F: "afs",
    0x6B414653: "afs", 0x73757245: "coda", 0x564C: "ncp", 0x0BD00BD0: "lustre", 0x47504653: "gpfs", 0x786F4256: "vboxsf", 0xBACBACBC: "vmhgfs",
    0x19830326: "beegfs", 0x7461636F: "ocfs2", 0x01161970: "gfs2", 0x20030528: "orangefs", 0xAAD7AAEA: "panfs", 0xBEEFDEAD: "snfs",
    0x61636673: "acfs", 0x013111A8: "ibrix", 0x7C7C6673: "prl_fs",
}
"""statfs's ``f_type`` (``linux/magic.h``, and the out-of-tree drivers' own) for filesystems whose files
another machine holds, or can write: a cluster filesystem's disk is shared, and whoever is root on any of
its machines decides who owns a file. Docker Desktop's bind mounts ("fakeowner", 0x6a656a63) are left out on
purpose, as in the Node port: that is how a developer mounts files into a container."""

# macOS statfs f_flags (sys/mount.h).
MNT_LOCAL: Final = 0x0000_1000
MNT_IGNORE_OWNERSHIP: Final = 0x0020_0000

_MOUNTINFO: Final = "/proc/self/mountinfo"
_LIB_SYSTEM: Final = "/usr/lib/libSystem.B.dylib"
# Larger than struct statfs on either system (120 bytes on 64-bit Linux, 2168 on macOS).
_BUFFER_SIZE: Final = 4096


class FilesystemKind(Enum):
    NETWORK = "network"
    """Another machine (a file server, or a virtual machine's host) holds the files."""
    OWNERS_IGNORED = "owners ignored"
    """A macOS volume mounted with ownership ignored: whoever asks is treated as each file's owner."""
    USER_MOUNTED = "user mounted"
    """A FUSE filesystem, or a macOS volume an ordinary user mounted, such as a disk image."""


@dataclass(frozen=True, slots=True)
class UnreliableFilesystem:
    """A filesystem whose owners and modes aren't this machine's kernel's to vouch for."""

    kind: FilesystemKind
    name: str
    """Its type, for messages, such as ``"nfs"``."""
    mounted_by: int | None = None
    """For :attr:`FilesystemKind.USER_MOUNTED`, the user who mounted it, or ``None`` if that couldn't be found."""


def from_linux(magic: int, mount_user: Callable[[], int | None]) -> UnreliableFilesystem | None:
    """What statfs's ``f_type`` says of a Linux filesystem; ``None`` for one that can be relied on.

    :param mount_user: for FUSE, the user who mounted it, or ``None`` if that can't be found
    """
    if magic == FUSE_MAGIC:
        return UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "fuse", mount_user())
    name = LINUX_NETWORK.get(magic)
    return None if name is None else UnreliableFilesystem(FilesystemKind.NETWORK, name)


def fuse_mount_user(mountinfo: str, major: int, minor: int) -> int | None:
    """The ``user_id`` option of the FUSE mount whose device is ``major:minor``, in the text of
    ``/proc/self/mountinfo``. ``None`` when no FUSE mount has that device, or it names no user: virtiofs,
    a virtual machine host's folder, reports FUSE's magic number but isn't a FUSE mount there."""
    device = f"{major}:{minor}"
    for line in mountinfo.split("\n"):
        # "36 35 0:42 / /mnt rw,nosuid shared:1 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000"
        before, separator, after = line.partition(" - ")
        mount, superblock = before.split(" "), after.split(" ")
        if not separator or len(mount) < 3 or mount[2] != device or len(superblock) < 3 or not superblock[0].startswith("fuse"):
            continue
        for option in superblock[2].split(","):
            name, _, value = option.partition("=")
            if name == "user_id":
                return int(value) if value.isascii() and value.isdigit() else None
        return None
    return None


def from_macos(flags: int, name: str, owner: int) -> UnreliableFilesystem | None:
    """What macOS statfs's ``f_flags``, ``f_fstypename`` and ``f_owner`` (who mounted it) say of a
    filesystem; ``None`` for one that can be relied on."""
    if not flags & MNT_LOCAL:
        return UnreliableFilesystem(FilesystemKind.NETWORK, name)
    if flags & MNT_IGNORE_OWNERSHIP:
        return UnreliableFilesystem(FilesystemKind.OWNERS_IGNORED, name)
    return None if owner == 0 else UnreliableFilesystem(FilesystemKind.USER_MOUNTED, name, owner)


def filesystem_of(path: str, device: int) -> UnreliableFilesystem | None:
    """The filesystem ``path`` - not a symbolic link, which statfs would follow - is on, if it is one whose
    owners and modes can't be relied on; ``None`` if it isn't, or off Linux and macOS.

    :param device: the path's ``st_dev``
    :raises OSError: the filesystem could not be examined
    """
    if sys.platform == "darwin":
        # struct statfs: f_owner u32 @56, f_type u32 @60, f_flags u32 @64, f_fssubtype u32 @68, f_fstypename char[16] @72.
        data = _statfs(path)
        owner, _, flags = struct.unpack_from("=III", data, 56)
        return from_macos(flags, data[72:88].split(b"\0", 1)[0].decode("ascii", "replace"), owner)
    if sys.platform.startswith("linux"):
        # f_type is 32 bits wide in the kernel, whatever width and sign this architecture gives it.
        magic = struct.unpack_from("@l", _statfs(path))[0] & 0xFFFFFFFF
        return from_linux(magic, lambda: _mounted_by(device))
    return None


def _mounted_by(device: int) -> int | None:
    try:
        with open(_MOUNTINFO, encoding="utf-8", errors="surrogateescape") as mounts:
            return fuse_mount_user(mounts.read(), os.major(device), os.minor(device))
    except OSError:
        return None  # no /proc: an unknown user, which the checks refuse


def _statfs(path: str) -> bytes:
    buffer = ctypes.create_string_buffer(_BUFFER_SIZE)
    statfs = _library_statfs()
    while statfs(os.fsencode(path), buffer) != 0:
        error = ctypes.get_errno()
        if error != errno.EINTR:
            raise OSError(error, f"Could not examine the filesystem '{path}' is on (errno {error}).")
    return buffer.raw


@functools.cache
def _library_statfs() -> Any:
    # The C library this process already runs on, never one loaded now (see L1).
    if sys.platform == "darwin":
        library = ctypes.CDLL(_LIB_SYSTEM, mode=os.RTLD_NOLOAD | os.RTLD_NOW, use_errno=True)  # type: ignore[attr-defined,unused-ignore]
    else:
        library = ctypes.CDLL(None, use_errno=True)
    # On an Intel Mac the plain name fills an older, different struct.
    statfs = library["statfs$INODE64" if sys.platform == "darwin" and platform.machine() == "x86_64" else "statfs"]
    statfs.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    statfs.restype = ctypes.c_int
    return statfs
