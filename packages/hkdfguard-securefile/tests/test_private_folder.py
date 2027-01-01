"""The rules for a folder written into, checked against a simulated filesystem so they run on every platform."""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from hkdfguard.securefile import verify_private_folder, verify_private_parent
from hkdfguard.securefile._filesystem import FilesystemKind, UnreliableFilesystem
from hkdfguard.securefile._macos_acl import AclWriteGrant
from hkdfguard.securefile._private_folder import verify
from hkdfguard.securefile._unix import UnixFileStatus, UnixFileType

WRITER = 1000
OTHER = 1001
OUT = "/home/ci/out"


class Files:
    """/home/ci/out, the writer's from /home/ci down, and /tmp, root's and sticky."""

    def __init__(self) -> None:
        self.entries: dict[str, UnixFileStatus] = {}
        self.links: dict[str, str] = {}
        self.dir("/", 0).dir("/home", 0).dir("/home/ci").dir(OUT).dir("/tmp", 0, 0o1777).dir("/tmp/out")

    def dir(self, path: str, owner: int = WRITER, mode: int = 0o755, acl: tuple[AclWriteGrant, ...] = ()) -> Files:
        self.entries[path] = UnixFileStatus(owner, owner, mode, UnixFileType.DIRECTORY, acl)
        return self

    def link(self, path: str, target: str, owner: int) -> Files:
        self.entries[path] = UnixFileStatus(owner, owner, 0o777, UnixFileType.SYMBOLIC_LINK)
        self.links[path] = target
        return self

    def verify(self, folder: str) -> str:
        return verify(folder, WRITER, self.entries.get, self.links.get)


@pytest.mark.parametrize("folder", [OUT, "/home", "/tmp/out"])
def test_a_folder_only_the_writer_and_root_can_change_passes(folder: str) -> None:
    assert Files().verify(folder) == folder


def test_a_link_on_the_way_is_followed_when_root_owns_it() -> None:
    assert Files().link("/work", "/home/ci", 0).verify("/work/out") == OUT


@pytest.mark.parametrize(("files", "folder", "why"), [
    (Files().dir(OUT, OTHER), OUT, "uid 1001"),
    (Files().dir(OUT, mode=0o775), OUT, "writable by"),
    (Files().dir(OUT, mode=0o757), OUT, "writable by every user"),
    (Files(), "/tmp", "writable by every user"),
    (Files().dir("/home/ci", OTHER), OUT, "'/home/ci'"),
    (Files().dir("/home/ci", mode=0o775), OUT, "'/home/ci'"),
    (Files().dir("/home/ci", mode=0o1777), OUT, "'/home/ci'"),  # sticky, but its owner isn't root
    (Files().link("/home/ci/link", OUT, WRITER), "/home/ci/link", "symbolic link"),
    (Files().link("/tmp/link", "/home/ci", OTHER), "/tmp/link/out", "uid 1001"),
])
def test_a_folder_someone_else_could_change_is_refused(files: Files, folder: str, why: str) -> None:
    with pytest.raises(PermissionError, match=why):
        files.verify(folder)


def test_a_folder_written_into_may_be_on_a_network_filesystem() -> None:
    files = Files()
    nfs = UnreliableFilesystem(FilesystemKind.NETWORK, "nfs")
    files.entries = {path: replace(status, filesystem=nfs) for path, status in files.entries.items()}
    assert files.verify(OUT) == OUT


def test_a_missing_folder_is_not_found() -> None:
    with pytest.raises(FileNotFoundError):
        Files().verify("/home/ci/none")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows itself removes .. as text")
def test_dot_dot_is_refused(tmp_path: Path) -> None:
    # <folder>/link/../out is <folder>/out as text, but the link's target's sibling to the system.
    tmp_path.chmod(0o700)
    for name in ("out", "..out"):
        (tmp_path / name).mkdir(0o700)
        verify_private_folder(str(tmp_path / name))
    (tmp_path / "link").symlink_to("/usr/bin")
    for path in (f"{tmp_path}/link/../out", f"{tmp_path}/out/..", "..", "../out"):
        with pytest.raises(ValueError, match=r"holds '\.\.'"):
            verify_private_folder(path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_on_real_folders(tmp_path: Path) -> None:
    tmp_path.chmod(0o700)
    assert verify_private_folder(str(tmp_path)) == os.path.realpath(tmp_path)
    tmp_path.chmod(0o770)
    with pytest.raises(PermissionError, match="writable by"):
        verify_private_folder(str(tmp_path))


# --- Where a folder is about to be made --------------------------------------------------------


@pytest.mark.parametrize(("folder", "resolved"), [("/home/ci", "/home/ci"), ("/tmp", "/tmp"), ("/", "/"), ("/work", "/home/ci")])
def test_a_place_only_the_writer_and_root_control_passes(folder: str, resolved: str) -> None:
    files = Files().link("/work", "/home/ci", 0)
    assert verify(folder, WRITER, files.entries.get, files.links.get, above=True) == resolved


@pytest.mark.parametrize(("files", "folder", "why"), [
    (Files().dir("/home/ci", mode=0o777), "/home/ci", "writable by every user"),
    (Files().dir("/tmp/theirs", OTHER), "/tmp/theirs", "uid 1001"),
    (Files().link("/tmp/link", "/home/ci", OTHER), "/tmp/link", "uid 1001"),
])
def test_a_place_someone_else_controls_is_refused(files: Files, folder: str, why: str) -> None:
    with pytest.raises(PermissionError, match=why):
        verify(folder, WRITER, files.entries.get, files.links.get, above=True)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_deepest_existing_folder_above_is_the_one_checked(tmp_path: Path) -> None:
    real = os.path.realpath(tmp_path)
    assert verify_private_parent(str(tmp_path / "a" / "b" / "c")) == real
    (tmp_path / "a").mkdir()
    (tmp_path / "a").chmod(0o777)
    with pytest.raises(PermissionError, match="writable by every user"):
        verify_private_parent(str(tmp_path / "a" / "b" / "c"))
    assert verify_private_parent(str(tmp_path / "a")) == real
    with pytest.raises(ValueError, match=r"holds '\.\.'"):
        verify_private_parent(str(tmp_path) + "/a/../b")
