"""Checks a folder files are about to be written into."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import PureWindowsPath

from hkdfguard.securefile import _win32
from hkdfguard.securefile._trust import KeyFileTrust
from hkdfguard.securefile._unix import UnixFileStatus, UnixFileType, UnixKeyFileChecks, read_link, status_or_none
from hkdfguard.securefile._win32 import SecurityDescriptorInfo
from hkdfguard.securefile._windows import AccountName, WindowsKeyFileChecks

_STICKY = 0o1000
_WHAT = "The folder"

# OWNER RIGHTS: whoever owns the folder, which is one of the trusted. os.mkdir(path, 0o700) grants it.
_OWNER_RIGHTS = "S-1-3-4"
# CREATOR OWNER: in an inherit-only entry, replaced by whoever creates the file, the user writing. (CREATOR
# GROUP becomes that user's primary group, which can be every user of a domain, so it isn't trusted.)
_CREATOR_OWNER = "S-1-3-0"
_LONG_PATH = 248


def verify_private_folder(folder: str) -> str:
    """Raises unless ``folder``, which must exist, is one only this process's user and the
    administrators can change, so whatever is written into it stays as written.

    On Linux and macOS: owned by the effective user or root,
    writable by neither its group nor others, with no access control list entry letting anyone else
    change it, and not a symbolic link. Every folder above it is held to the same rule, but for a
    root-owned sticky one such as /tmp, where nobody else can rename or remove what the user owns; and
    a symbolic link on the way is followed only if root or the user owns it. The filesystem's kind isn't
    checked, as :class:`TrustedFile` checks it: what is written is ciphertext, which a reader checks
    again.

    On Windows: the folder and every folder above it are owned by the user, SYSTEM, Administrators or
    TrustedInstaller; the folder grants no one else the right to change it or what is in it, or is
    created in it; no folder above it grants anyone else the right to delete or rename what is in it, or
    to take control of it; and none, the drive root aside, is a symbolic link, junction or other reparse point.

    :param folder: an absolute path. On Linux and macOS it may hold no ``..``: after a symbolic link the
        system takes that as the parent of the link's target, so the folder checked need not be the one
        written to. Pass ``os.path.abspath(folder)``, and write to that same path or the one returned
    :returns: the path it resolves to, which holds no symbolic link
    :raises ValueError: on Linux and macOS, the path holds ``..``
    :raises FileNotFoundError: the folder, or one above it, doesn't exist
    :raises PermissionError: the folder, or one above it, could be changed by someone else, or it is a link
    :raises OSError: a component could not be examined
    """
    if sys.platform == "win32":
        path = os.path.abspath(folder)
        verify_windows(path, _win32.current_user_sid(), lambda item: _win32.security_descriptor_of(_extended_length(item)),
                       lambda item: _win32.file_attributes(_extended_length(item)), _win32.account_name)
        return path
    # normpath removes ".." as text; the system resolves it after following links. (Windows removes it as text too.)
    if ".." in folder.split("/"):
        raise ValueError(f"'{folder}' holds '..', which the system resolves only after following symbolic links, so the folder checked might "
                         "not be the one written to. Pass the full path, and write to that same path.")
    return verify(os.path.normpath(folder), os.geteuid(), status_or_none, read_link)


def verify_private_parent(path: str) -> str:
    """Raises unless ``path``, which need not exist, is somewhere only this process's user and the
    administrators could rename or replace it once made: the deepest folder above it that exists, and
    every one above that, passes the rule :func:`verify_private_folder` has for the folders above its
    own. So a root-owned sticky folder such as ``/tmp`` passes. Call it before creating ``path`` and any
    folders missing above it, so that nothing is made through a link or in a folder someone else controls.

    :param path: an absolute path, as :func:`verify_private_folder` takes it
    :returns: the path that existing folder resolves to
    :raises ValueError: on Linux and macOS, the path holds ``..``
    :raises PermissionError: a folder above it could be changed by someone else
    :raises OSError: what exists above it isn't a folder, or could not be examined
    """
    if sys.platform == "win32":
        existing = _deepest_existing(os.path.abspath(path), lambda item: os.path.lexists(_extended_length(item)))
        verify_windows(existing, _win32.current_user_sid(), lambda item: _win32.security_descriptor_of(_extended_length(item)),
                       lambda item: _win32.file_attributes(_extended_length(item)), _win32.account_name, above=True)
        return existing
    if ".." in path.split("/"):
        raise ValueError(f"'{path}' holds '..', which the system resolves only after following symbolic links. Pass the full path.")
    return verify(_deepest_existing(os.path.normpath(path), os.path.lexists), os.geteuid(), status_or_none, read_link, above=True)


def _deepest_existing(path: str, exists: Callable[[str], bool]) -> str:
    """The deepest folder above ``path`` that exists; the root, if none does."""
    folder = os.path.dirname(path)
    while not exists(folder) and os.path.dirname(folder) != folder:
        folder = os.path.dirname(folder)
    return folder


def verify_windows(folder: str, user: str, get_security: Callable[[str], SecurityDescriptorInfo], get_attributes: Callable[[str], int],
                   account_name: AccountName, *, above: bool = False) -> None:
    """:func:`verify_private_folder`'s Windows rules over the security descriptors and attributes given.

    Checked from the drive root down, so once a folder has passed, no one else can swap what is below it
    for another, during the check or the writes that follow it, which are by path. Above the folder,
    creating new entries is allowed: it can't affect a folder that already exists. On the drive root
    Delete is ignored, since a root can't be deleted or renamed and a data drive's grants it to
    Authenticated Users. The folder's inherit-only entries are held to its rule too: they grant nothing on
    the folder, but each file written there would take them.

    :param user: the SID of the user writing
    :param above: ``folder`` is only a folder above the one to be written: held to their rule
    """
    checks = WindowsKeyFileChecks
    trusted = (*checks.ALWAYS_TRUSTED, user, _OWNER_RIGHTS)
    path = PureWindowsPath(folder)
    items = [str(item) for item in (*reversed(path.parents), path)]
    for index, item in enumerate(items):
        # Permissions first: they are read through a link, so a link put there afterwards is seen.
        security = get_security(item)
        if index > 0 and get_attributes(item) & _win32.FILE_ATTRIBUTE_REPARSE_POINT:
            raise _refused(folder, f"'{item}' is a symbolic link, junction or other reparse point; write to the real folder")
        if index == len(items) - 1 and not above:
            # Write attributes too: enough to turn an empty folder into a junction.
            guarded = checks.GUARDED_RIGHTS | checks.WRITE_ATTRIBUTES
        else:
            guarded = checks.GUARDED_PARENT_RIGHTS if index > 0 else checks.GUARDED_ROOT_RIGHTS
        owners = "this user, SYSTEM, Administrators or TrustedInstaller"
        why = checks.why_untrusted(security, item, guarded, trusted, account_name=account_name, owners=owners)
        if why is not None:
            raise _refused(folder, why)
        if index == len(items) - 1 and not above:
            why = checks.why_untrusted(_only_inherited(security), item, guarded, (*trusted, _CREATOR_OWNER), account_name=account_name,
                                       owners=owners)
            if why is not None:
                raise _refused(folder, f"{why}, on what is created in it")


def _only_inherited(security: SecurityDescriptorInfo) -> SecurityDescriptorInfo:
    """``security`` with its inherit-only entries alone, as they apply to what is created in the folder."""
    return replace(security, aces=tuple(replace(ace, flags=ace.flags & ~_win32.INHERIT_ONLY_ACE) for ace in security.aces
                                        if ace.flags & _win32.INHERIT_ONLY_ACE))


def _refused(folder: str, why: str) -> PermissionError:
    return PermissionError(f"'{folder}' isn't a folder only this user and administrators can change: {why}. Nothing was written. Remove that "
                           "access, with inherited permissions if it comes from them, or write to a folder under this user's profile.")


def _extended_length(path: str) -> str:
    """A long Windows path (absolute and normalized) in its extended-length form, which the calls need past
    MAX_PATH; a shorter one, or one already in it, as it is."""
    if len(path) < _LONG_PATH or path.startswith(("\\\\?\\", "\\\\.\\")):
        return path
    return "\\\\?\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\\\?\\" + path


def verify(folder: str, effective_user_id: int, get_status: Callable[[str], UnixFileStatus | None],
           get_link: Callable[[str], str | None], *, above: bool = False) -> str:
    """:func:`verify_private_folder` over the statuses and links given; with ``above``,
    :func:`verify_private_parent` over the existing folder given."""
    named = get_status(folder)
    if not above and named is not None and named.type is UnixFileType.SYMBOLIC_LINK:
        raise PermissionError(f"'{folder}' is a symbolic link: write to the folder itself.")

    def status_of(path: str) -> UnixFileStatus | None:
        status = get_status(path)
        return None if status is None else replace(status, filesystem=None)

    def status_above(path: str) -> UnixFileStatus | None:
        status = status_of(path)
        if status is not None and status.type is UnixFileType.DIRECTORY and status.owner_id == 0 and status.mode & _STICKY:
            return replace(status, mode=status.mode & ~(UnixFileStatus.GROUP_WRITE | UnixFileStatus.OTHER_WRITE), acl_write_grants=())
        return status

    trust = KeyFileTrust(unix_user_ids=[effective_user_id])
    resolved = UnixKeyFileChecks.resolve(folder, trust, status_above, get_link, expected_type=UnixFileType.DIRECTORY, what=_WHAT)
    assert resolved is not None  # a missing path raises unless allow_missing
    status = (status_above if above else status_of)(resolved)
    if status is None:
        raise FileNotFoundError(f"{_WHAT} '{folder}' was not found.")
    # The folder itself has no sticky allowance: it is where the files go.
    UnixKeyFileChecks._require_trusted(resolved, status, trust, folder, _WHAT)
    return resolved
