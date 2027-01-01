"""P-11 (27 December 2026 review): the Windows rules for a folder to write into. The policy runs on every
platform against folders described here; the last test runs it on real ones."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
from hkdfguard.securefile import verify_private_folder
from hkdfguard.securefile._private_folder import _extended_length, verify_windows
from hkdfguard.securefile._win32 import (
    ACCESS_ALLOWED_ACE_TYPE,
    ACCESS_DENIED_ACE_TYPE,
    FILE_ATTRIBUTE_REPARSE_POINT,
    INHERIT_ONLY_ACE,
    Ace,
    SecurityDescriptorInfo,
)

SYSTEM = "S-1-5-18"
ADMINISTRATORS = "S-1-5-32-544"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
OWNER_RIGHTS = "S-1-3-4"
CREATOR_OWNER = "S-1-3-0"
CREATOR_GROUP = "S-1-3-1"
AUTHENTICATED_USERS = "S-1-5-11"
USER = "S-1-5-21-1-2-3-1001"
OTHER = "S-1-5-21-1-2-3-1002"

FULL_CONTROL = 0x1F01FF
MODIFY = 0x1301BF

ROOT = "C:\\"
PARENT = "C:\\build"
OUT = "C:\\build\\out"


def allow(sid: str, rights: int, flags: int = 0) -> Ace:
    return Ace(ACCESS_ALLOWED_ACE_TYPE, flags, rights, sid)


def folder(owner: str | None, *extra: Ace) -> SecurityDescriptorInfo:
    return SecurityDescriptorInfo(owner, False, (
        allow(SYSTEM, FULL_CONTROL), allow(ADMINISTRATORS, FULL_CONTROL), allow(USER, FULL_CONTROL), allow(OWNER_RIGHTS, FULL_CONTROL),
        allow(AUTHENTICATED_USERS, 0x1200A9), *extra))


def verify(changed: dict[str, SecurityDescriptorInfo] | None = None, *, path: str = OUT, link: str | None = None) -> None:
    folders = {ROOT: folder(TRUSTED_INSTALLER), PARENT: folder(ADMINISTRATORS), OUT: folder(USER)} | (changed or {})
    verify_windows(path, USER, folders.__getitem__, lambda item: FILE_ATTRIBUTE_REPARSE_POINT if item == link else 0x10, lambda _: None)


def refused(why: str, changed: dict[str, SecurityDescriptorInfo] | None = None, *, link: str | None = None) -> None:
    with pytest.raises(PermissionError, match=re.escape(f"'{OUT}' isn't a folder only this user and administrators can change: {why}")):
        verify(changed, link=link)


def test_a_folder_only_the_user_and_administrators_can_change_passes() -> None:
    verify()


# Create files, create folders, write extended attributes, delete what is in it, write attributes (enough to
# make an empty folder a junction), delete, change permissions, take ownership, generic all, generic write, and
# modify: what a folder made under a drive's root inherits.
@pytest.mark.parametrize("rights", [0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000, MODIFY])
def test_the_folder_granting_anyone_else_a_way_to_change_it_is_refused(rights: int) -> None:
    refused(f"'{OUT}' grants ", {OUT: folder(USER, allow(AUTHENTICATED_USERS, rights))})


@pytest.mark.parametrize("sid", [AUTHENTICATED_USERS, CREATOR_GROUP])
@pytest.mark.parametrize("rights", [0x2, 0x100, 0x10000, 0x40000, 0x10000000, 0x40000000, MODIFY])
def test_the_folder_granting_anyone_else_a_way_to_change_what_is_created_in_it_is_refused(rights: int, sid: str) -> None:
    changed = {OUT: folder(USER, allow(sid, rights, INHERIT_ONLY_ACE))}
    refused(f"'{OUT}' grants ", changed)
    with pytest.raises(PermissionError, match=re.escape(f" to {sid}, on what is created in it. ")):
        verify(changed)


def test_an_entry_for_what_is_created_in_the_folder_that_cannot_be_evaluated_is_refused() -> None:
    refused(f"'{OUT}' has an access control entry of type 0x05", {OUT: folder(USER, Ace(5, INHERIT_ONLY_ACE, MODIFY, None))})


def test_the_folder_may_pass_on_full_control_to_the_trusted_and_read_to_anyone() -> None:
    passed_on = [allow(sid, FULL_CONTROL, INHERIT_ONLY_ACE) for sid in (SYSTEM, ADMINISTRATORS, USER, OWNER_RIGHTS, CREATOR_OWNER)]
    verify({OUT: folder(USER, *passed_on, allow(AUTHENTICATED_USERS, 0x1200A9, INHERIT_ONLY_ACE),
                        Ace(ACCESS_DENIED_ACE_TYPE, INHERIT_ONLY_ACE, MODIFY, OTHER))})


@pytest.mark.parametrize("rights", [0x40, 0x10000, 0x40000, 0x80000, 0x10000000])
def test_a_folder_above_granting_anyone_else_a_way_to_swap_what_is_below_is_refused(rights: int) -> None:
    refused(f"'{PARENT}' grants ", {PARENT: folder(ADMINISTRATORS, allow(OTHER, rights))})


def test_a_folder_above_may_let_others_create_entries_and_pass_on_what_does_not_apply_to_it() -> None:
    verify({PARENT: folder(ADMINISTRATORS, allow(AUTHENTICATED_USERS, 0x116), allow(AUTHENTICATED_USERS, MODIFY, INHERIT_ONLY_ACE))})


def test_the_drive_root_may_grant_modify_but_not_deleting_what_is_in_it() -> None:
    data_drive = {ROOT: folder(SYSTEM, allow(AUTHENTICATED_USERS, MODIFY))}
    verify(data_drive)
    with pytest.raises(PermissionError):
        verify(data_drive, path=ROOT)  # written into, it is held to the folder's rule
    refused(f"'{ROOT}' grants ", {ROOT: folder(SYSTEM, allow(AUTHENTICATED_USERS, 0x40))})


def test_where_a_folder_is_about_to_be_made_is_held_to_the_rule_for_a_folder_above() -> None:
    def above(security: SecurityDescriptorInfo) -> None:
        folders = {ROOT: folder(TRUSTED_INSTALLER), PARENT: security}
        verify_windows(PARENT, USER, folders.__getitem__, lambda _: 0x10, lambda _: None, above=True)

    above(folder(ADMINISTRATORS, allow(AUTHENTICATED_USERS, 0x116), allow(AUTHENTICATED_USERS, MODIFY, INHERIT_ONLY_ACE)))
    with pytest.raises(PermissionError, match="grants"):
        above(folder(ADMINISTRATORS, allow(OTHER, 0x40)))
    with pytest.raises(PermissionError, match="is owned by"):
        above(folder(OTHER))


@pytest.mark.parametrize("path", [OUT, PARENT, ROOT])
@pytest.mark.parametrize(("owner", "described"), [(OTHER, OTHER), (None, "an unknown principal")])
def test_an_owner_who_is_neither_the_user_nor_an_administrator_is_refused(path: str, owner: str | None, described: str) -> None:
    refused(f"'{path}' is owned by {described}, not this user, ", {path: folder(owner)})


def test_a_folder_with_no_access_control_list_is_refused() -> None:
    refused(f"'{OUT}' has no DACL", {OUT: SecurityDescriptorInfo(USER, True, ())})


@pytest.mark.parametrize("link", [OUT, PARENT])
def test_a_link_on_the_path_is_refused(link: str) -> None:
    refused(f"'{link}' is a symbolic link, junction or other reparse point", link=link)


def test_only_long_paths_take_the_extended_length_form() -> None:
    name = "a" * 250
    assert _extended_length(OUT) == OUT
    assert _extended_length(ROOT + name) == "\\\\?\\C:\\" + name
    assert _extended_length("\\\\server\\share\\" + name) == "\\\\?\\UNC\\server\\share\\" + name
    assert _extended_length("\\\\?\\C:\\" + name) == "\\\\?\\C:\\" + name


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only: real folders' access control lists")
def test_real_folders_pass_when_private_and_are_refused_once_everyone_may_modify_them(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    verify_private_folder(str(out))

    def icacls(*arguments: str) -> None:
        subprocess.run(["icacls.exe", *arguments], check=True, capture_output=True)

    icacls(str(out), "/grant", "*S-1-3-0:(OI)(CI)(IO)F")
    verify_private_folder(str(out))

    # Nothing on the folder itself, but every file written there would be Everyone's to change.
    icacls(str(out), "/grant", "*S-1-1-0:(OI)(IO)M")
    with pytest.raises(PermissionError, match=r"\(S-1-1-0\), on what is created in it"):
        verify_private_folder(str(out))
    icacls(str(out), "/remove", "*S-1-1-0")
    verify_private_folder(str(out))

    icacls(str(tmp_path), "/grant", "*S-1-1-0:M")

    with pytest.raises(PermissionError, match=r"\(S-1-1-0\)"):
        verify_private_folder(str(tmp_path))
    with pytest.raises(PermissionError, match=re.escape(f"'{tmp_path}' grants")):
        verify_private_folder(str(out))
