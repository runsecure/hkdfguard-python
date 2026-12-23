"""D13: only the native library reads a key file. The packages a key file's path passes through -
hkdfguard-dataencryptionkey, hkdfguard-native and hkdfguard-options - hold it as a string, so none
may use anything that could open, read, stat, watch or check the trust of a file
(native-integration-v1 §14.3). Checked in their source, so a use in any function, default or
decorator fails."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGES = Path(__file__).resolve().parents[2]

KEY_FILE_PATH_PACKAGES = {
    "hkdfguard-dataencryptionkey": PACKAGES / "hkdfguard-dataencryptionkey" / "src" / "hkdfguard" / "dataencryptionkey",
    "hkdfguard-native": PACKAGES / "hkdfguard-native" / "src" / "hkdfguard" / "native",
    "hkdfguard-options": PACKAGES / "hkdfguard-options" / "src" / "hkdfguard" / "options",
}

FORBIDDEN_MODULES = {"pathlib", "shutil", "io", "fileinput", "mmap", "tempfile", "glob", "hkdfguard.securefile"}
"""Modules whose whole purpose is files and folders."""
FORBIDDEN_NAMES = {"open", "TrustedFile", "KeyFileTrust", "Path", "PurePath"}
"""Names that open a file or check one's trust, however they were imported."""
FORBIDDEN_OS = {
    "open", "stat", "lstat", "fstat", "access", "scandir", "listdir", "walk", "readlink", "realpath",
    "exists", "isfile", "isdir", "islink", "getmtime", "getsize", "getctime", "getatime", "samefile",
    "chmod", "chown", "remove", "unlink", "rename", "replace",
}
"""``os`` and ``os.path`` functions that touch the filesystem. ``os.path.abspath`` and the other
string-only functions are allowed: they never look at the file."""


def forbidden_uses(root: Path) -> list[str]:
    found: list[str] = []
    for source in sorted(root.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"), str(source))
        where = source.relative_to(root)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found.extend(f"{where}:{node.lineno} imports {a.name}" for a in node.names if _forbidden_module(a.name))
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if _forbidden_module(module):
                    found.append(f"{where}:{node.lineno} imports from {module}")
                found.extend(f"{where}:{node.lineno} imports {a.name}" for a in node.names if a.name in FORBIDDEN_NAMES
                             or (module in ("os", "os.path") and a.name in FORBIDDEN_OS))
            elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
                found.append(f"{where}:{node.lineno} uses {node.id}")
            elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_OS and _is_os(node.value):
                found.append(f"{where}:{node.lineno} uses {ast.unparse(node)}")
    return found


def _forbidden_module(name: str) -> bool:
    return any(name == m or name.startswith(m + ".") for m in FORBIDDEN_MODULES)


def _is_os(node: ast.expr) -> bool:
    text = ast.unparse(node)
    return text in ("os", "os.path", "path", "posixpath", "ntpath")


@pytest.mark.parametrize("package", sorted(KEY_FILE_PATH_PACKAGES))
def test_a_package_a_key_file_path_passes_through_uses_no_file_api(package: str) -> None:
    root = KEY_FILE_PATH_PACKAGES[package]
    assert root.is_dir(), root

    found = forbidden_uses(root)

    assert not found, f"{package}: " + "; ".join(found) + ": only the native library reads a key file (D13)."


def test_the_check_finds_a_file_api_where_one_is_used() -> None:
    # hkdfguard-securefile opens and checks files: the check must see that, or it proves nothing.
    found = forbidden_uses(PACKAGES / "hkdfguard-securefile" / "src" / "hkdfguard" / "securefile")

    assert any("os.open" in f or "os.fstat" in f or "os.lstat" in f for f in found), found
