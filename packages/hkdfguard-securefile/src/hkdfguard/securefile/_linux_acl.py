"""Who a Linux POSIX access ACL lets change a path.

With an access ACL, the group bits of ``st_mode`` show the ACL's mask, not the owning group's
entry, and a named entry - ``setfacl -m u:www-data:rwx`` - grants what no mode bit names. The kernel
keeps the ACL in the ``system.posix_acl_access`` extended attribute, in the layout
``include/uapi/linux/posix_acl_xattr.h`` fixes: a little-endian version (2), then 8-byte entries of
a 16-bit tag, 16-bit permissions and 32-bit id.

Only named entries are reported. The owner's entry is the mode's owner bits, "other" is its other
bits, and the owning group's entry is masked by the group bits the checks already read. A named
entry's write counts only where the mask allows it, as the kernel's own check does. NFSv4 ACLs
(``system.nfs4_acl``) and anything a FUSE filesystem decides for itself aren't seen.
"""

from __future__ import annotations

import errno
import os
import struct
import sys
from typing import Final

from hkdfguard.securefile._macos_acl import AclWriteGrant

ACCESS_ACL: Final = "system.posix_acl_access"
_VERSION: Final = 2
_HEADER: Final = struct.Struct("<I")
_ENTRY: Final = struct.Struct("<HHI")

_ACL_USER_OBJ: Final = 0x01
_ACL_USER: Final = 0x02
_ACL_GROUP_OBJ: Final = 0x04
_ACL_GROUP: Final = 0x08
_ACL_MASK: Final = 0x10
_ACL_OTHER: Final = 0x20
_ACL_WRITE: Final = 0x02

# getxattr's answers for "no ACL here": no such attribute, or a filesystem without POSIX ACLs.
_NO_ACL: Final = frozenset({errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP})


def write_grants(path: str) -> tuple[AclWriteGrant, ...]:
    """Every user or group a named entry of the path's own access ACL lets write, after the mask;
    empty when it has none. The path itself is read, never what a symbolic link points to. A
    directory's default ACL only passes to new children, which are checked on their own.

    :raises PermissionError: this account may not read the ACL (EACCES)
    :raises OSError: it could not be read for any other reason
    """
    if sys.platform != "linux":
        return ()
    try:
        data = os.getxattr(path, ACCESS_ACL, follow_symlinks=False)
    except OSError as error:
        if error.errno in _NO_ACL:
            return ()
        if error.errno == errno.EACCES:
            raise PermissionError(f"This account may not read the access control list of '{path}' (EACCES).") from error
        raise OSError(error.errno, f"Could not read the access control list of '{path}' (errno {error.errno}).") from error
    return grants_of(data)


def grants_of(data: bytes) -> tuple[AclWriteGrant, ...]:
    """The write grants of a ``system.posix_acl_access`` value. One that can't be parsed - a
    version or tag this code doesn't know, or a length that isn't whole entries - grants
    :attr:`AclWriteGrant.UNKNOWN`, which is never trusted."""
    if len(data) < _HEADER.size or (len(data) - _HEADER.size) % _ENTRY.size or _HEADER.unpack_from(data)[0] != _VERSION:
        return (AclWriteGrant.UNKNOWN,)
    mask = _ACL_WRITE  # without a mask entry (only the three base entries) nothing is masked
    named: list[AclWriteGrant] = []
    for tag, permissions, identifier in _ENTRY.iter_unpack(data[_HEADER.size:]):
        if tag == _ACL_MASK:
            mask = permissions & _ACL_WRITE
        elif tag in (_ACL_USER, _ACL_GROUP):
            if permissions & _ACL_WRITE:
                named.append(AclWriteGrant(tag == _ACL_GROUP, identifier))
        elif tag not in (_ACL_USER_OBJ, _ACL_GROUP_OBJ, _ACL_OTHER):
            return (AclWriteGrant.UNKNOWN,)
    return tuple(named) if mask else ()
