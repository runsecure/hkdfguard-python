"""P-9 (27 December 2026 review): a filesystem whose owners and modes someone else chooses is refused.
The classification and the rule run on every platform."""

from __future__ import annotations

import os
import sys

import pytest
from hkdfguard.securefile import KeyFileTrust
from hkdfguard.securefile import _filesystem as fs
from hkdfguard.securefile._filesystem import FilesystemKind, UnreliableFilesystem
from hkdfguard.securefile._unix import UnixFileStatus, UnixFileType, UnixKeyFileChecks

DEPLOYER = 1001
KEY_FILE = "/etc/hkdfguard/v1.key"

MOUNTINFO = """\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
36 22 0:42 / /mnt/a rw,nosuid shared:9 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000
37 22 0:43 / /mnt/b rw - fuse.csi driver rw,user_id=0,group_id=0,allow_other
38 22 0:44 / /mnt/c rw - virtiofs share rw
39 22 0:45 / /mnt/d rw - fuse.odd x rw,group_id=0
40 22 0:46 / /mnt/e rw - fuse.odd x rw,user_id=many
not a mount
"""


def _never() -> int | None:
    raise AssertionError("asked who mounted it")


# ext4, overlayfs (a container's own), tmpfs, and Docker Desktop's bind mounts, accepted on purpose.
@pytest.mark.parametrize("magic", [0xEF53, 0x794C7630, 0x01021994, 0x6A656A63])
def test_a_local_linux_filesystem_is_relied_on(magic: int) -> None:
    assert fs.from_linux(magic, _never) is None


@pytest.mark.parametrize(("magic", "name"), [
    (0x6969, "nfs"), (0x517B, "smb"), (0xFF534D42, "cifs"), (0xFE534D42, "smb2"), (0x01021997, "9p"), (0x00C36400, "ceph"), (0x5346414F, "afs"),
    (0x6B414653, "afs"), (0x73757245, "coda"), (0x564C, "ncp"), (0x0BD00BD0, "lustre"), (0x47504653, "gpfs"), (0x786F4256, "vboxsf"),
    (0xBACBACBC, "vmhgfs"),
    # Cluster filesystems, and a hypervisor's shared folders.
    (0x19830326, "beegfs"), (0x7461636F, "ocfs2"), (0x01161970, "gfs2"), (0x20030528, "orangefs"), (0xAAD7AAEA, "panfs"), (0xBEEFDEAD, "snfs"),
    (0x61636673, "acfs"), (0x013111A8, "ibrix"), (0x7C7C6673, "prl_fs"),
])
def test_a_linux_network_filesystem_is_recognised(magic: int, name: str) -> None:
    assert fs.from_linux(magic, _never) == UnreliableFilesystem(FilesystemKind.NETWORK, name)


def test_fuse_carries_who_mounted_it() -> None:
    assert fs.from_linux(fs.FUSE_MAGIC, lambda: 1000) == UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "fuse", 1000)


# Then: no such device; virtiofs, which the host serves; no user; something that isn't one.
@pytest.mark.parametrize(("minor", "user"), [(42, 1000), (43, 0), (1, None), (44, None), (45, None), (46, None)])
def test_the_fuse_mounts_user_is_found_by_device(minor: int, user: int | None) -> None:
    assert fs.fuse_mount_user(MOUNTINFO, 0, minor) == user


def test_a_macos_filesystem_is_relied_on_only_when_local_keeping_owners_and_mounted_by_root() -> None:
    assert fs.from_macos(fs.MNT_LOCAL, "apfs", 0) is None
    assert fs.from_macos(0, "smbfs", 0) == UnreliableFilesystem(FilesystemKind.NETWORK, "smbfs")
    assert fs.from_macos(fs.MNT_LOCAL | fs.MNT_IGNORE_OWNERSHIP, "exfat", 0) == UnreliableFilesystem(FilesystemKind.OWNERS_IGNORED, "exfat")
    assert fs.from_macos(fs.MNT_LOCAL, "apfs", 501) == UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "apfs", 501)


@pytest.mark.skipif(sys.platform == "win32", reason="statfs is Linux's and macOS's")
def test_the_real_root_filesystem_is_relied_on_and_a_missing_path_is_an_error() -> None:
    assert fs.filesystem_of("/", os.lstat("/").st_dev) is None
    with pytest.raises(OSError, match="Could not examine the filesystem '/hkdfguard-never-there'"):
        fs.filesystem_of("/hkdfguard-never-there", 0)


def _resolve(on: str, filesystem: UnreliableFilesystem) -> str:
    def status(path: str) -> UnixFileStatus:
        kind = UnixFileType.REGULAR_FILE if path == KEY_FILE else UnixFileType.DIRECTORY
        return UnixFileStatus(0, 0, 0o600, kind, filesystem=filesystem if path == on else None)

    return UnixKeyFileChecks.resolve_trusted(KEY_FILE, KeyFileTrust(unix_user_ids=[DEPLOYER]), status, lambda _: None)


@pytest.mark.parametrize("on", ["/", "/etc/hkdfguard", KEY_FILE])
@pytest.mark.parametrize(("filesystem", "why"), [
    (UnreliableFilesystem(FilesystemKind.NETWORK, "nfs"), r"a network or host-shared filesystem \(nfs\)"),
    (UnreliableFilesystem(FilesystemKind.OWNERS_IGNORED, "exfat"), "a volume .* ownership ignored"),
    (UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "fuse", 1002), "a filesystem .* mounted by uid 1002"),
    (UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "fuse"), "a filesystem .* mounted by an unknown account"),
])
def test_an_unreliable_filesystem_is_refused_for_the_file_and_every_folder(on: str, filesystem: UnreliableFilesystem, why: str) -> None:
    with pytest.raises(PermissionError, match=f"'{on}' is on {why}"):
        _resolve(on, filesystem)


@pytest.mark.parametrize("user", [0, DEPLOYER])
def test_a_filesystem_root_or_a_trusted_user_mounted_is_accepted(user: int) -> None:
    assert _resolve(KEY_FILE, UnreliableFilesystem(FilesystemKind.USER_MOUNTED, "fuse", user)) == KEY_FILE
