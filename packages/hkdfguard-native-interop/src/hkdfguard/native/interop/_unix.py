"""What the macOS and Linux loaders both ask of a path: lstat's owner, permissions and type."""

from __future__ import annotations

import errno
import os
import stat
import sys
from dataclasses import dataclass
from enum import Enum

from hkdfguard.native.interop._macos_acl import AclWriteGrant, write_grants


class UnixFileType(Enum):
    OTHER = "special file"
    REGULAR_FILE = "regular file"
    DIRECTORY = "directory"
    SYMBOLIC_LINK = "symbolic link"


@dataclass(frozen=True)
class UnixFileStatus:
    """What lstat reports about one path: its owner, group, permission bits, and type - and which
    file it is (device and inode) and when that file last changed (ctime, which a rename or any
    other change to it moves, and which only root can set back), so a later look can tell whether
    the path still names the very file that was checked. On macOS, also whom its extended ACL lets
    change it, which the mode bits don't show."""

    owner_id: int
    group_id: int
    mode: int
    type: UnixFileType
    device: int = 0
    inode: int = 0
    changed_ns: int = 0
    acl_write_grants: tuple[AclWriteGrant, ...] = ()
    """Whom an allow entry of its macOS extended ACL gives a write right; empty when nobody, and
    always on Linux."""

    @staticmethod
    def of(path: str) -> UnixFileStatus:
        """lstat: describes the path itself, never what a symbolic link points to.

        :raises OSError: lstat failed
        """
        info = os.lstat(path)
        kind = (UnixFileType.REGULAR_FILE if stat.S_ISREG(info.st_mode) else UnixFileType.DIRECTORY if stat.S_ISDIR(info.st_mode)
                else UnixFileType.SYMBOLIC_LINK if stat.S_ISLNK(info.st_mode) else UnixFileType.OTHER)
        # A symbolic link's own ACL decides nothing; the macOS loader refuses one anyway.
        grants = write_grants(path) if sys.platform == "darwin" and kind is not UnixFileType.SYMBOLIC_LINK else ()
        return UnixFileStatus(info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), kind, info.st_dev, info.st_ino, info.st_ctime_ns, grants)


def probe(path: str) -> int:
    """lstat's errno for ``path``, or 0 if something is there - so "can't look" is never mistaken
    for "not there"."""
    try:
        os.lstat(path)
        return 0
    except OSError as error:
        return error.errno or errno.EIO
