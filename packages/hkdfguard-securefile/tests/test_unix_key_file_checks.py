"""The Linux and macOS key-file location rules, checked against simulated filesystems so they run on
every platform. test_trusted_key_file.py runs them against the real filesystem."""

from __future__ import annotations

import os
import stat
import struct

import pytest
from hkdfguard.securefile import KeyFileTrust
from hkdfguard.securefile._linux_acl import grants_of
from hkdfguard.securefile._macos_acl import AclWriteGrant
from hkdfguard.securefile._unix import UnixFileStatus, UnixFileType, UnixKeyFileChecks, same_file

ROOT = 0
DEPLOYER = 1001
APP = 1002
DEPLOYERS_GROUP = 2001

KEY_FILE = "/etc/hkdfguard/keys/v1.key"

DEPLOYER_TRUST = KeyFileTrust(unix_user_ids=[DEPLOYER], unix_group_ids=[DEPLOYERS_GROUP])


class FileSystem:
    """A simulated filesystem: what lstat sees, and what each symbolic link holds."""

    def __init__(self) -> None:
        self.entries: dict[str, UnixFileStatus] = {}
        self.links: dict[str, str] = {}

    def dir(self, path: str, owner: int = ROOT, mode: int = 0o755, group: int = ROOT, acl: tuple[AclWriteGrant, ...] = ()) -> FileSystem:
        self.entries[path] = UnixFileStatus(owner, group, mode, UnixFileType.DIRECTORY, acl)
        return self

    def file(self, path: str, owner: int = ROOT, mode: int = 0o640, group: int = ROOT, acl: tuple[AclWriteGrant, ...] = ()) -> FileSystem:
        self.entries[path] = UnixFileStatus(owner, group, mode, UnixFileType.REGULAR_FILE, acl)
        return self

    def link(self, path: str, target: str, owner: int = ROOT) -> FileSystem:
        self.entries[path] = UnixFileStatus(owner, owner, 0o777, UnixFileType.SYMBOLIC_LINK)
        self.links[path] = target
        return self

    def other(self, path: str) -> FileSystem:
        self.entries[path] = UnixFileStatus(ROOT, ROOT, 0o640, UnixFileType.OTHER)
        return self

    def resolve(self, path: str, trust: KeyFileTrust = KeyFileTrust.ADMINISTRATORS_ONLY) -> str:
        return UnixKeyFileChecks.resolve_trusted(path, trust, self.entries.get, self.links.get)


def standard() -> FileSystem:
    return FileSystem().dir("/").dir("/etc").dir("/etc/hkdfguard").dir("/etc/hkdfguard/keys")


def test_root_owned_throughout_resolves() -> None:
    assert standard().file(KEY_FILE).resolve(KEY_FILE) == KEY_FILE


def test_readable_by_others_is_never_refused() -> None:
    assert standard().file(KEY_FILE, mode=0o644).resolve(KEY_FILE) == KEY_FILE


def test_a_file_owned_by_the_application_is_refused() -> None:
    fs = standard().file(KEY_FILE, owner=APP, group=APP)

    with pytest.raises(PermissionError, match="uid 1002"):
        fs.resolve(KEY_FILE)


def test_a_file_owned_by_a_trusted_deployer_resolves() -> None:
    assert standard().file(KEY_FILE, owner=DEPLOYER, group=DEPLOYER).resolve(KEY_FILE, DEPLOYER_TRUST) == KEY_FILE


def test_a_directory_owned_by_an_untrusted_user_is_refused() -> None:
    fs = standard().dir("/etc/hkdfguard/keys", owner=APP, group=APP).file(KEY_FILE)

    with pytest.raises(PermissionError, match="'/etc/hkdfguard/keys'"):
        fs.resolve(KEY_FILE)


def test_an_untrusted_root_is_refused() -> None:
    fs = standard().dir("/", mode=0o777).file(KEY_FILE)

    with pytest.raises(PermissionError):
        fs.resolve(KEY_FILE)


def test_a_root_that_can_not_be_examined_is_refused() -> None:
    with pytest.raises(PermissionError):
        FileSystem().resolve(KEY_FILE)


def test_a_world_writable_directory_is_refused_even_with_the_sticky_bit() -> None:
    fs = FileSystem().dir("/").dir("/tmp", mode=0o1777).dir("/tmp/keys").file("/tmp/keys/v1.key")

    with pytest.raises(PermissionError, match="writable by every user"):
        fs.resolve("/tmp/keys/v1.key")


def test_a_world_writable_file_is_refused_whatever_is_trusted() -> None:
    with pytest.raises(PermissionError):
        standard().file(KEY_FILE, mode=0o777).resolve(KEY_FILE, DEPLOYER_TRUST)


def test_group_writable_is_refused_unless_the_group_is_trusted() -> None:
    fs = standard().dir("/etc/hkdfguard/keys", mode=0o775, group=DEPLOYERS_GROUP).file(KEY_FILE, mode=0o660, group=DEPLOYERS_GROUP)

    with pytest.raises(PermissionError, match="group 2001"):
        fs.resolve(KEY_FILE)
    assert fs.resolve(KEY_FILE, DEPLOYER_TRUST) == KEY_FILE


def test_group_writable_by_another_group_is_refused_even_with_a_trusted_group() -> None:
    with pytest.raises(PermissionError):
        standard().file(KEY_FILE, mode=0o660, group=APP).resolve(KEY_FILE, DEPLOYER_TRUST)


@pytest.mark.parametrize("grant", [AclWriteGrant(False, APP), AclWriteGrant(True, APP), AclWriteGrant.UNKNOWN])
def test_an_acl_entry_letting_an_untrusted_principal_write_is_refused(grant: AclWriteGrant) -> None:
    # chmod +a "user:app allow write" leaves the mode bits as they were.
    with pytest.raises(PermissionError, match=f"access control list entry that lets {grant} change it"):
        standard().file(KEY_FILE, acl=(grant,)).resolve(KEY_FILE, DEPLOYER_TRUST)
    with pytest.raises(PermissionError, match="access control list"):
        standard().dir("/etc/hkdfguard", acl=(grant,)).file(KEY_FILE).resolve(KEY_FILE, DEPLOYER_TRUST)


def test_an_acl_entry_for_root_or_a_trusted_principal_is_accepted() -> None:
    grants = (AclWriteGrant(False, ROOT), AclWriteGrant(False, DEPLOYER), AclWriteGrant(True, DEPLOYERS_GROUP))
    assert standard().dir("/etc/hkdfguard/keys", acl=grants).file(KEY_FILE, acl=grants).resolve(KEY_FILE, DEPLOYER_TRUST) == KEY_FILE
    # The group must be trusted as a group: a uid of the same number isn't it.
    with pytest.raises(PermissionError, match="group 1001"):
        standard().file(KEY_FILE, acl=(AclWriteGrant(True, DEPLOYER),)).resolve(KEY_FILE, DEPLOYER_TRUST)


def test_a_root_owned_symbolic_link_is_followed_and_its_target_checked() -> None:
    # macOS: /etc is a root-owned link to private/etc.
    fs = (FileSystem().dir("/").link("/etc", "private/etc").dir("/private").dir("/private/etc").dir("/private/etc/hkdfguard")
          .file("/private/etc/hkdfguard/v1.key"))

    assert fs.resolve("/etc/hkdfguard/v1.key") == "/private/etc/hkdfguard/v1.key"


def test_an_absolute_symbolic_link_restarts_from_root() -> None:
    fs = standard().file(KEY_FILE).dir("/srv").link("/srv/current.key", KEY_FILE)

    assert fs.resolve("/srv/current.key") == KEY_FILE


def test_a_symbolic_link_owned_by_an_untrusted_user_is_not_followed() -> None:
    fs = standard().file(KEY_FILE).dir("/srv").link("/srv/current.key", KEY_FILE, owner=APP)

    with pytest.raises(PermissionError, match="symbolic link owned by uid 1002"):
        fs.resolve("/srv/current.key")


def test_a_symbolic_link_owned_by_a_trusted_deployer_is_followed() -> None:
    fs = standard().file(KEY_FILE).dir("/srv").link("/srv/current.key", KEY_FILE, owner=DEPLOYER)

    assert fs.resolve("/srv/current.key", DEPLOYER_TRUST) == KEY_FILE


def test_a_symbolic_link_into_an_untrusted_directory_is_refused() -> None:
    fs = (standard().dir("/home").dir("/home/app", owner=APP, group=APP).file("/home/app/v1.key", owner=APP, group=APP)
          .link(KEY_FILE, "/home/app/v1.key"))

    with pytest.raises(PermissionError):
        fs.resolve(KEY_FILE)


def test_a_symbolic_link_loop_is_refused() -> None:
    fs = FileSystem().dir("/").link("/a", "/b").link("/b", "/a")

    with pytest.raises(PermissionError, match=f"more than {UnixKeyFileChecks.MAX_SYMBOLIC_LINKS} symbolic links"):
        fs.resolve("/a")


def test_an_unreadable_symbolic_link_is_refused() -> None:
    fs = standard().file(KEY_FILE).dir("/srv").link("/srv/current.key", KEY_FILE)
    del fs.links["/srv/current.key"]

    with pytest.raises(PermissionError, match="could not be read as a symbolic link"):
        fs.resolve("/srv/current.key")


def test_dot_and_dot_dot_are_resolved_after_links_the_way_the_kernel_does() -> None:
    fs = standard().file(KEY_FILE)

    assert fs.resolve("/etc/./hkdfguard/keys/../keys//v1.key") == KEY_FILE
    assert fs.resolve("/../etc/hkdfguard/keys/v1.key") == KEY_FILE


def test_a_missing_file_is_not_found() -> None:
    with pytest.raises(FileNotFoundError):
        standard().resolve(KEY_FILE)


def test_a_path_through_a_file_is_not_found() -> None:
    with pytest.raises(FileNotFoundError):
        standard().file(KEY_FILE).resolve(KEY_FILE + "/more")


def test_a_directory_is_refused() -> None:
    with pytest.raises(PermissionError, match="not a regular file"):
        standard().resolve("/etc/hkdfguard/keys")


def test_a_device_is_refused() -> None:
    with pytest.raises(PermissionError):
        standard().other(KEY_FILE).resolve(KEY_FILE)


def test_a_relative_path_is_an_argument_error() -> None:
    with pytest.raises(ValueError, match="not an absolute path"):
        standard().resolve("keys/v1.key")


def test_an_error_examining_a_component_is_passed_on() -> None:
    def failing(path: str) -> UnixFileStatus | None:
        if path == "/etc/hkdfguard":
            raise PermissionError("EACCES")
        return standard().file(KEY_FILE).entries.get(path)

    with pytest.raises(PermissionError, match="EACCES"):
        UnixKeyFileChecks.resolve_trusted(KEY_FILE, KeyFileTrust.ADMINISTRATORS_ONLY, failing, lambda path: None)


@pytest.mark.parametrize(("path", "parent"), [("/etc/hkdfguard", "/etc"), ("/etc", "/"), ("/", "/")])
def test_parent_of_is_the_lexical_parent(path: str, parent: str) -> None:
    assert UnixKeyFileChecks.parent_of(path) == parent


@pytest.mark.parametrize("suffix", ["/", "/.", "//", "/./"])
def test_a_file_named_as_a_directory_is_not_found_as_the_kernel_refuses_it(suffix: str) -> None:
    with pytest.raises(FileNotFoundError, match="not a directory"):
        standard().file(KEY_FILE).resolve(KEY_FILE + suffix)
    assert standard().file(KEY_FILE).resolve("/etc/hkdfguard//keys/./v1.key") == KEY_FILE


# --- Linux POSIX access ACLs ------------------------------------------------------------------------

USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
NO_ID = 0xFFFFFFFF


def posix_acl(*entries: tuple[int, int, int], version: int = 2) -> bytes:
    """A system.posix_acl_access value: (tag, permissions, id) entries, as setfacl writes them."""
    return struct.pack("<I", version) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


BASE = ((USER_OBJ, 7, NO_ID), (GROUP_OBJ, 5, NO_ID), (OTHER, 5, NO_ID))


def test_a_posix_acl_of_the_base_entries_alone_grants_nothing_the_mode_doesnt_show() -> None:
    assert grants_of(posix_acl(*BASE)) == ()
    # The owning group's entry is behind the mask, which the mode's group bits show.
    assert grants_of(posix_acl((USER_OBJ, 7, NO_ID), (GROUP_OBJ, 7, NO_ID), (MASK, 7, NO_ID), (OTHER, 5, NO_ID))) == ()


def test_each_named_entry_with_write_is_a_grant_when_the_mask_lets_it_through() -> None:
    acl = posix_acl(BASE[0], (USER, 7, 33), (USER, 5, 34), (GROUP, 2, 2001), (GROUP, 4, 2002), BASE[1], (MASK, 7, NO_ID), BASE[2])
    assert grants_of(acl) == (AclWriteGrant(False, 33), AclWriteGrant(True, 2001))


def test_a_mask_without_write_takes_every_named_write_away() -> None:
    assert grants_of(posix_acl(BASE[0], (USER, 7, 33), (GROUP, 7, 2001), BASE[1], (MASK, 5, NO_ID), BASE[2])) == ()


@pytest.mark.parametrize("data", [b"", b"\x02\x00\x00", posix_acl(*BASE, version=1), posix_acl(*BASE) + b"\x00", posix_acl(*BASE, (0x40, 0, 0))])
def test_a_posix_acl_that_cant_be_parsed_grants_an_unknown_principal_never_trusted(data: bytes) -> None:
    assert grants_of(data) == (AclWriteGrant.UNKNOWN,)
    with pytest.raises(PermissionError, match="unresolvable principal"):
        standard().file(KEY_FILE, acl=grants_of(data)).resolve(KEY_FILE, DEPLOYER_TRUST)


def test_the_reviews_case_a_trusted_group_folder_with_a_leftover_user_entry_is_refused() -> None:
    # root:deploy 0775 (the group bits are the mask), deploy trusted, and setfacl -m u:www-data:rwx left behind.
    grants = grants_of(posix_acl(BASE[0], (USER, 7, 33), (GROUP_OBJ, 7, NO_ID), (MASK, 7, NO_ID), BASE[2]))
    with pytest.raises(PermissionError, match="lets uid 33 change it"):
        standard().dir("/etc/hkdfguard/keys", mode=0o775, group=DEPLOYERS_GROUP, acl=grants).file(KEY_FILE).resolve(KEY_FILE, DEPLOYER_TRUST)


# --- Matching the opened file ---------------------------------------------------------------------


def _fstat(mode: int = stat.S_IFREG | 0o640, uid: int = ROOT, gid: int = ROOT, device: int = 7, inode: int = 42) -> os.stat_result:
    return os.stat_result((mode, inode, device, 1, uid, gid, 0, 0, 0, 0))


CHECKED = UnixFileStatus(ROOT, ROOT, 0o640, UnixFileType.REGULAR_FILE, (), 7, 42)


def test_the_opened_file_must_be_the_checked_file_with_its_checked_owner_and_mode() -> None:
    assert same_file(CHECKED, _fstat())
    for opened in (_fstat(inode=43), _fstat(device=8), _fstat(uid=APP), _fstat(gid=DEPLOYERS_GROUP), _fstat(mode=stat.S_IFREG | 0o660),
                   _fstat(mode=stat.S_IFIFO | 0o640)):
        assert not same_file(CHECKED, opened)


# --- resolve: directories, missing paths, and what the path is called --------------------------


def resolve_with(fs: FileSystem, path: str, **options: object) -> str | None:
    return UnixKeyFileChecks.resolve(path, KeyFileTrust.ADMINISTRATORS_ONLY, fs.entries.get, fs.links.get, **options)  # type: ignore[arg-type]


def test_resolve_accepts_a_directory_when_asked_for_one_and_only_then() -> None:
    fs = standard()
    assert resolve_with(fs, "/etc/hkdfguard/keys", expected_type=UnixFileType.DIRECTORY) == "/etc/hkdfguard/keys"
    with pytest.raises(PermissionError, match="which is not a regular file"):
        resolve_with(fs, "/etc/hkdfguard/keys")
    with pytest.raises(PermissionError, match="which is not a directory"):
        resolve_with(fs.file(KEY_FILE), KEY_FILE, expected_type=UnixFileType.DIRECTORY)


def test_resolve_allows_a_missing_path_only_beneath_trusted_directories() -> None:
    fs = standard()
    assert resolve_with(fs, "/etc/hkdfguard/keys/absent", allow_missing=True) is None
    assert resolve_with(fs, "/etc/absent/deeper/still", allow_missing=True) is None
    with pytest.raises(FileNotFoundError):
        resolve_with(fs, "/etc/hkdfguard/keys/absent")

    # Whoever can write the directory could create what is missing in it.
    fs.dir("/srv", owner=APP)
    with pytest.raises(PermissionError, match="owned by uid 1002"):
        resolve_with(fs, "/srv/modules", allow_missing=True)


def test_resolve_names_the_path_as_told() -> None:
    fs = standard().dir("/opt", mode=0o777)
    with pytest.raises(PermissionError, match=r"^OPENSSL_MODULES '/opt/mods' is not trusted: '/opt' is writable by every user\. Keep it where"):
        resolve_with(fs, "/opt/mods", expected_type=UnixFileType.DIRECTORY, allow_missing=True, what="OPENSSL_MODULES")
    with pytest.raises(PermissionError, match=r"^Key file '/opt/k' is not trusted: .*\. Keep key files where"):
        resolve_with(fs, "/opt/k")
