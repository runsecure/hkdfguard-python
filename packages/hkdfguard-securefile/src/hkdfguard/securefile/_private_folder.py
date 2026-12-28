"""Checks a folder files are about to be written into."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace

from hkdfguard.securefile._trust import KeyFileTrust
from hkdfguard.securefile._unix import UnixFileStatus, UnixFileType, UnixKeyFileChecks, read_link, status_or_none

_STICKY = 0o1000
_WHAT = "The folder"


def verify_private_folder(folder: str) -> str:
    """Raises unless ``folder``, which must exist, is one only this process's user and root can
    change, so whatever is written into it stays as written: owned by the effective user or root,
    writable by neither its group nor others, with no access control list entry letting anyone else
    change it, and not a symbolic link. Every folder above it is held to the same rule, but for a
    root-owned sticky one such as /tmp, where nobody else can rename or remove what the user owns; and
    a symbolic link on the way is followed only if root or the user owns it. The filesystem's kind isn't
    checked, as :class:`TrustedFile` checks it: what is written is ciphertext, which a reader checks
    again. Linux and macOS only.

    :param folder: an absolute path
    :returns: the path it resolves to, which holds no symbolic link
    :raises FileNotFoundError: the folder, or one above it, doesn't exist
    :raises PermissionError: the folder, or one above it, could be changed by someone else, or it is a link
    :raises OSError: a component could not be examined
    """
    return verify(os.path.normpath(folder), os.geteuid(), status_or_none, read_link)


def verify(folder: str, effective_user_id: int, get_status: Callable[[str], UnixFileStatus | None],
           get_link: Callable[[str], str | None]) -> str:
    """:func:`verify_private_folder` over the statuses and links given."""
    named = get_status(folder)
    if named is not None and named.type is UnixFileType.SYMBOLIC_LINK:
        raise PermissionError(f"'{folder}' is a symbolic link: write to the folder itself.")

    def status_of(path: str) -> UnixFileStatus | None:
        status = get_status(path)
        return None if status is None else replace(status, filesystem=None)

    def above(path: str) -> UnixFileStatus | None:
        status = status_of(path)
        if status is not None and status.type is UnixFileType.DIRECTORY and status.owner_id == 0 and status.mode & _STICKY:
            return replace(status, mode=status.mode & ~(UnixFileStatus.GROUP_WRITE | UnixFileStatus.OTHER_WRITE), acl_write_grants=())
        return status

    trust = KeyFileTrust(unix_user_ids=[effective_user_id])
    resolved = UnixKeyFileChecks.resolve(folder, trust, above, get_link, expected_type=UnixFileType.DIRECTORY, what=_WHAT)
    assert resolved is not None  # a missing path raises unless allow_missing
    status = status_of(resolved)
    if status is None:
        raise FileNotFoundError(f"{_WHAT} '{folder}' was not found.")
    # The folder itself has no sticky allowance: it is where the files go.
    UnixKeyFileChecks._require_trusted(resolved, status, trust, folder, _WHAT)
    return resolved
