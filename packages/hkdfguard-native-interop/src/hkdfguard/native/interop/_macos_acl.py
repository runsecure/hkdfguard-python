"""Who a macOS extended ACL lets change a path.

The mode bits the trust checks read don't show an ACL: ``chmod +a "user:someone allow write"`` leaves
a 0755 directory 0755. This module is the same file in hkdfguard-securefile and
hkdfguard-native-interop, which each have Unix trust checks and share no dependency to hold it; a
test keeps the two copies identical.
"""

from __future__ import annotations

import ctypes
import errno
import functools
import os
from dataclasses import dataclass
from typing import Any, ClassVar, Final

_LIB_SYSTEM: Final = "/usr/lib/libSystem.B.dylib"

_ACL_TYPE_EXTENDED: Final = 0x100
_ACL_FIRST_ENTRY: Final = 0
_ACL_NEXT_ENTRY: Final = -1
_ACL_EXTENDED_ALLOW: Final = 1
_ACL_ENTRY_ONLY_INHERIT: Final = 1 << 8
_ID_TYPE_UID: Final = 0
_ID_TYPE_GID: Final = 1

WRITE_RIGHTS: Final = (1 << 2, 1 << 4, 1 << 5, 1 << 6, 1 << 8, 1 << 10, 1 << 12, 1 << 13)
"""Rights that change a file or directory, what is in it, or who may: write data or add a file,
delete, append or add a subdirectory, delete a child, write attributes or extended attributes, write
the ACL and mode, change the owner."""


@dataclass(frozen=True, slots=True)
class AclWriteGrant:
    """One principal a macOS extended ACL entry lets change a file or directory: a user or a group,
    by id. :attr:`UNKNOWN` when the entry's GUID maps to no local user or group."""

    UNKNOWN: ClassVar[AclWriteGrant]
    """A grantee that could not be resolved; never trusted."""

    is_group: bool
    id: int

    def __str__(self) -> str:
        if self == AclWriteGrant.UNKNOWN:
            return "an unresolvable principal"
        return f"group {self.id}" if self.is_group else f"uid {self.id}"


AclWriteGrant.UNKNOWN = AclWriteGrant(False, 0xFFFFFFFF)


def write_grants(path: str) -> tuple[AclWriteGrant, ...]:
    """Every principal an allow entry of the path's own extended ACL gives a write right; empty when
    it has no ACL. The path itself is read, never what a symbolic link points to. Entries that only
    pass to new children (inherit-only) don't apply to the path and are skipped; the children they
    would reach are checked on their own.

    :raises OSError: the ACL could not be read
    """
    library = _library()
    acl = library.acl_get_link_np(os.fsencode(path), _ACL_TYPE_EXTENDED)
    if not acl:
        error = ctypes.get_errno()
        # No ACL at all is ENOENT; so is a path that vanished, which the caller's lstat sees.
        if error == errno.ENOENT:
            return ()
        raise OSError(error, f"Could not read the access control list of '{path}' (errno {error}).")

    try:
        grants: list[AclWriteGrant] = []
        entry = ctypes.c_void_p()
        entry_id = _ACL_FIRST_ENTRY
        while library.acl_get_entry(acl, entry_id, ctypes.byref(entry)) == 0:
            entry_id = _ACL_NEXT_ENTRY
            tag = ctypes.c_int()
            flags = ctypes.c_void_p()
            permissions = ctypes.c_void_p()
            if (library.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or library.acl_get_flagset_np(entry, ctypes.byref(flags)) != 0
                    or library.acl_get_permset(entry, ctypes.byref(permissions)) != 0):
                raise OSError(errno.EIO, f"Could not read an entry of the access control list of '{path}'.")
            if tag.value != _ACL_EXTENDED_ALLOW or library.acl_get_flag_np(flags, _ACL_ENTRY_ONLY_INHERIT) == 1:
                continue
            if any(library.acl_get_perm_np(permissions, right) == 1 for right in WRITE_RIGHTS):
                grants.append(_grantee(library, entry))
        return tuple(grants)
    finally:
        library.acl_free(acl)


def _grantee(library: Any, entry: ctypes.c_void_p) -> AclWriteGrant:
    guid = library.acl_get_qualifier(entry)
    if not guid:
        return AclWriteGrant.UNKNOWN
    try:
        principal = ctypes.c_uint32()
        kind = ctypes.c_int()
        if library.mbr_uuid_to_id(guid, ctypes.byref(principal), ctypes.byref(kind)) != 0:
            return AclWriteGrant.UNKNOWN
        if kind.value == _ID_TYPE_UID:
            return AclWriteGrant(False, principal.value)
        if kind.value == _ID_TYPE_GID:
            return AclWriteGrant(True, principal.value)
        return AclWriteGrant.UNKNOWN
    finally:
        library.acl_free(guid)


@functools.cache
def _library() -> Any:
    # The libSystem this process already runs on, never one loaded now (see L1).
    library = ctypes.CDLL(_LIB_SYSTEM, mode=os.RTLD_NOLOAD | os.RTLD_NOW, use_errno=True)  # type: ignore[attr-defined,unused-ignore]
    void_p, int_p = ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
    library.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
    library.acl_get_link_np.restype = void_p
    library.acl_get_entry.argtypes = [void_p, ctypes.c_int, ctypes.POINTER(void_p)]
    library.acl_get_entry.restype = ctypes.c_int
    library.acl_get_tag_type.argtypes = [void_p, int_p]
    library.acl_get_tag_type.restype = ctypes.c_int
    library.acl_get_flagset_np.argtypes = [void_p, ctypes.POINTER(void_p)]
    library.acl_get_flagset_np.restype = ctypes.c_int
    library.acl_get_flag_np.argtypes = [void_p, ctypes.c_int]
    library.acl_get_flag_np.restype = ctypes.c_int
    library.acl_get_permset.argtypes = [void_p, ctypes.POINTER(void_p)]
    library.acl_get_permset.restype = ctypes.c_int
    library.acl_get_perm_np.argtypes = [void_p, ctypes.c_int]
    library.acl_get_perm_np.restype = ctypes.c_int
    library.acl_get_qualifier.argtypes = [void_p]
    library.acl_get_qualifier.restype = void_p
    library.acl_free.argtypes = [void_p]
    library.acl_free.restype = ctypes.c_int
    library.mbr_uuid_to_id.argtypes = [void_p, ctypes.POINTER(ctypes.c_uint32), int_p]
    library.mbr_uuid_to_id.restype = ctypes.c_int
    return library
