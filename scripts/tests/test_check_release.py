"""Tests scripts/check-release.py, its index replaced by a fake: uv run pytest scripts/tests"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_release", Path(__file__).parent.parent / "check-release.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_release = _load()
WHEEL = "hkdfguard_cache-1.2.3-py3-none-any.whl"
SDIST = "hkdfguard_cache-1.2.3.tar.gz"


class Index:
    def __init__(self) -> None:
        self.files: dict[str, dict[str, bytes]] = {}
        self.versions: dict[str, list[str]] = {}

    def page(self, index: str, name: str) -> dict[str, Any]:
        return {"versions": self.versions.get(name, []),
                "files": [{"filename": file, "hashes": {"sha256": hashlib.sha256(data).hexdigest()}} for file, data in self.files.get(name, {}).items()]}


@pytest.fixture
def index(monkeypatch: pytest.MonkeyPatch) -> Index:
    fake = Index()
    monkeypatch.setattr(check_release, "project_page", fake.page)
    return fake


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    directory = tmp_path / "dist"
    directory.mkdir()
    (directory / WHEEL).write_bytes(b"wheel")
    (directory / SDIST).write_bytes(b"sdist")
    return directory


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    package = tmp_path / "packages" / "hkdfguard-cache"
    package.mkdir(parents=True)
    (tmp_path / "docs").mkdir()
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "hkdfguard"\nversion = "1.2.3"\ndependencies = [\n    "hkdfguard-cache==1.2.3",\n]\n')
    (package / "pyproject.toml").write_text('[project]\nname = "hkdfguard-cache"\nversion = "1.2.3"\n')
    (tmp_path / "docs" / "release-notes.md").write_text("# Release notes\n\n## 1.2.3 (pre-release)\n\n## 1.2.30\n")
    monkeypatch.setattr(check_release, "ROOT", tmp_path)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    return tmp_path


def test_a_prepared_version_passes_and_is_written_out(root: Path, index: Index, monkeypatch: pytest.MonkeyPatch) -> None:
    index.versions["hkdfguard"] = ["1.2.2"]
    monkeypatch.setenv("GITHUB_OUTPUT", str(root / "out"))
    assert check_release.main(["version", "1.2.3"]) == 0
    assert (root / "out").read_text() == "version=1.2.3\nprerelease=false\n"


@pytest.mark.parametrize("version", ["v1.2.3", "1.2", "1.2.3\nx=1", "1.2.3;id", "", "1.2.4"])
def test_a_version_that_isnt_one_or_isnt_the_prepared_one_is_refused(root: Path, index: Index, version: str) -> None:
    assert check_release.main(["version", version]) == 1


def test_a_sibling_pinned_to_another_version_is_refused(root: Path, index: Index) -> None:
    path = root / "pyproject.toml"
    path.write_text(path.read_text().replace("cache==1.2.3", "cache==1.2.2"))
    assert check_release.main(["version", "1.2.3"]) == 1


def test_a_version_without_release_notes_is_refused_but_can_be_rehearsed(root: Path, index: Index) -> None:
    (root / "docs" / "release-notes.md").write_text("## 1.2.30\n\n## 1.2.3rc1\n\n### 1.2.3\n")
    assert check_release.main(["version", "--offline"]) == 1
    assert check_release.main(["version", "1.2.3", "--rehearsal"]) == 0


def test_a_version_pypi_has_of_any_distribution_is_refused(root: Path, index: Index) -> None:
    index.versions["hkdfguard-cache"] = ["1.2.3"]
    assert check_release.main(["version", "1.2.3"]) == 1
    assert check_release.main(["version", "1.2.3", "--offline"]) == 0


@pytest.mark.parametrize(("version", "expected"), [("0.9.4", True), ("1.0.0rc1", True), ("1.0.0.dev1", True), ("1.0.0", False), ("10.0.1.post1", False)])
def test_prereleases(version: str, expected: bool) -> None:
    assert check_release.is_prerelease(version) is expected


def test_the_digest_covers_every_name_and_byte(dist: Path) -> None:
    made = check_release.digest(dist)
    assert check_release.main(["digest", str(dist), "--expect", made]) == 0
    assert check_release.main(["digest", str(dist), "--expect", ""]) == 1
    (dist / "more").mkdir()
    (dist / "more" / "extra.whl").write_bytes(b"")
    assert check_release.main(["digest", str(dist), "--expect", made]) == 1
    (dist / "more" / "extra.whl").unlink()
    assert check_release.digest(dist) == made
    (dist / WHEEL).write_bytes(b"Wheel")
    assert check_release.digest(dist) != made


def test_an_empty_directory_has_no_digest(tmp_path: Path) -> None:
    assert check_release.main(["digest", str(tmp_path)]) == 1


def test_an_upload_can_go_on_only_past_the_same_files(dist: Path, index: Index) -> None:
    assert check_release.main(["published", str(dist), "1.2.3"]) == 0  # none there
    index.files["hkdfguard-cache"] = {WHEEL: b"wheel"}
    assert check_release.main(["published", str(dist), "1.2.3"]) == 0  # one there, the same
    index.files["hkdfguard-cache"][SDIST] = b"another"
    assert check_release.main(["published", str(dist), "1.2.3"]) == 1


def test_waiting_needs_every_file(dist: Path, index: Index, monkeypatch: pytest.MonkeyPatch) -> None:
    index.files["hkdfguard-cache"] = {WHEEL: b"wheel"}
    monkeypatch.setattr(check_release.time, "sleep", lambda _: index.files["hkdfguard-cache"].update({SDIST: b"sdist"}))
    assert check_release.main(["published", str(dist), "1.2.3", "--wait", "1"]) == 0
    del index.files["hkdfguard-cache"][SDIST]
    monkeypatch.setattr(check_release.time, "sleep", lambda _: None)
    clock = iter([0.0, 30.0, 61.0])
    monkeypatch.setattr(check_release.time, "monotonic", lambda: next(clock))
    assert check_release.main(["published", str(dist), "1.2.3", "--wait", "1"]) == 1


def test_files_of_another_version_are_refused(dist: Path, index: Index) -> None:
    assert check_release.main(["published", str(dist), "1.2.4"]) == 1
