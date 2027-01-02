"""The checks release.yml makes around a release, apart from what is in the distributions (check-dist.py).

    python scripts/check-release.py version [VERSION] [--rehearsal | --offline]
    python scripts/check-release.py digest dist [--expect SHA256]
    python scripts/check-release.py published dist VERSION [--index testpypi] [--wait MINUTES]

* ``version``: every pyproject.toml has VERSION, and pins its siblings to it, as set-version.py
  writes them; docs/release-notes.md has a heading for it; and PyPI has no file of it yet. Without
  VERSION, the version is the root pyproject.toml's. ``--offline`` doesn't ask PyPI; ``--rehearsal``
  checks only the pyproject.toml files. Writes ``version`` and ``prerelease`` to GITHUB_OUTPUT.
* ``digest``: prints one SHA-256 over the name and contents of every file in the directory, or, with
  ``--expect``, fails unless that is it. An empty ``--expect`` fails: a job output that was never set.
* ``published``: every file of VERSION the index already has must be the one in the directory, byte
  for byte. An upload that skips existing files is only safe after this. With ``--wait``, every file
  must be there too, within that many minutes.

Standard library only, so it runs before anything is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
INDEXES = {"pypi": "https://pypi.org/simple/", "testpypi": "https://test.pypi.org/simple/"}
POLL_SECONDS = 30


class ReleaseError(Exception):
    """Why the release must not go on."""


def _set_version() -> ModuleType:
    spec = importlib.util.spec_from_file_location("set_version", Path(__file__).with_name("set-version.py"))
    if spec is None or spec.loader is None:
        raise ImportError("scripts/set-version.py can't be loaded.")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def is_prerelease(version: str) -> bool:
    """0.x, and any version with an a, b, rc or dev part: never shown as GitHub's latest release."""
    return version.startswith("0.") or re.search(r"a|b|rc|dev", version) is not None


def check_version(root: Path, version: str) -> list[str]:
    """Checks every pyproject.toml is set to ``version``, and returns the distributions' names."""
    set_version = _set_version()
    if set_version._VERSION.fullmatch(version) is None:
        raise ReleaseError(f"{version!r} is not a release version such as 1.0.0, 1.0.0rc1 or 1.0.0.dev1 (without a v).")
    names = []
    for path in [root / "pyproject.toml", *sorted(root.glob("packages/*/pyproject.toml"))]:
        text = path.read_text(encoding="utf-8")
        if set_version.set_version(text, version) != text:
            raise ReleaseError(f"{path.relative_to(root).as_posix()} isn't set to {version}: run python scripts/set-version.py {version}, "
                               "then uv lock, and merge that first.")
        names.append(str(tomllib.loads(text)["project"]["name"]))
    return names


def check_release_notes(root: Path, version: str) -> None:
    notes = (root / "docs" / "release-notes.md").read_text(encoding="utf-8")
    if re.search(rf"^## {re.escape(version)}(?:[ \t].*)?$", notes, re.MULTILINE) is None:
        raise ReleaseError(f"docs/release-notes.md has no '## {version}' heading.")


def project_page(index: str, name: str) -> dict[str, Any]:
    """The index's page for a project (PEP 691); an empty one if it has no such project."""
    request = urllib.request.Request(INDEXES[index] + name + "/",  # noqa: S310 - https, from INDEXES
                                     headers={"Accept": "application/vnd.pypi.simple.v1+json", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - as above
            page: dict[str, Any] = json.load(response)
            return page
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return {"files": [], "versions": []}
        raise


def check_unpublished(names: list[str], version: str) -> None:
    there = [name for name in names if version in project_page("pypi", name)["versions"]]
    if there:
        raise ReleaseError(f"PyPI already has {version} of {', '.join(there)}. If its release failed part way, re-run that run's failed jobs; "
                           "otherwise use a new version.")


def distributions(directory: Path) -> dict[str, str]:
    """The SHA-256 of every file in ``directory``, by its path there."""
    files = {path.relative_to(directory).as_posix(): path for path in directory.rglob("*") if path.is_symlink() or not path.is_dir()}
    if not files:
        raise ReleaseError(f"{directory} holds no files.")
    return {name: hashlib.sha256(files[name].read_bytes()).hexdigest() for name in sorted(files)}


def digest(directory: Path) -> str:
    return hashlib.sha256("".join(f"{sha256}  {name}\n" for name, sha256 in distributions(directory).items()).encode()).hexdigest()


def missing_from_index(files: dict[str, str], index: str) -> list[str]:
    """Which of ``files`` the index doesn't have. Any it has must be the same file."""
    by_project: dict[str, list[str]] = {}
    for name in files:
        by_project.setdefault(name.split("-", 1)[0].replace("_", "-").lower(), []).append(name)
    missing = []
    for project, names in by_project.items():
        published = {file["filename"]: file["hashes"].get("sha256") for file in project_page(index, project)["files"]}
        for name in names:
            if name not in published:
                missing.append(name)
            elif published[name] != files[name]:
                raise ReleaseError(f"{index} already has a different {name} (SHA-256 {published[name]}, not {files[name]}). "
                                   "A file there can never be replaced: use a new version.")
    return missing


def check_published(directory: Path, version: str, index: str, wait_minutes: int | None) -> None:
    files = distributions(directory)
    other = [name for name in files if name.removesuffix(".tar.gz").split("-")[1:2] != [version]]
    if other:
        raise ReleaseError(f"not files of version {version}: {', '.join(other)}.")
    deadline = time.monotonic() + 60 * (wait_minutes or 0)
    while True:
        missing = missing_from_index(files, index)
        print(f"{index} has {len(files) - len(missing)} of {len(files)} files, each the one built here.", flush=True)
        if wait_minutes is None or not missing:
            return
        if time.monotonic() > deadline:
            raise ReleaseError(f"{index} still doesn't have {', '.join(missing)}. Look there, then re-run this job.")
        time.sleep(POLL_SECONDS)


def run(arguments: argparse.Namespace) -> None:
    if arguments.command == "digest":
        actual = digest(arguments.directory)
        if arguments.expect is not None and actual != arguments.expect:
            raise ReleaseError(f"{arguments.directory} is not what the build job made ({actual}, not {arguments.expect or 'set'}).")
        print(actual)
    elif arguments.command == "published":
        check_published(arguments.directory, arguments.version, arguments.index, arguments.wait)
    else:
        version = arguments.version
        if version is None:
            version = str(tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])
        names = check_version(ROOT, version)
        if not arguments.rehearsal:
            check_release_notes(ROOT, version)
            if not arguments.offline:
                check_unpublished(names, version)
        prerelease = str(is_prerelease(version)).lower()
        print(f"Version {version} of {len(names)} distributions (pre-release: {prerelease}).")
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as file:
                file.write(f"version={version}\nprerelease={prerelease}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    version = commands.add_parser("version")
    version.add_argument("version", nargs="?")
    version.add_argument("--rehearsal", action="store_true")
    version.add_argument("--offline", action="store_true")
    digest_command = commands.add_parser("digest")
    digest_command.add_argument("directory", type=Path)
    digest_command.add_argument("--expect")
    published = commands.add_parser("published")
    published.add_argument("directory", type=Path)
    published.add_argument("version")
    published.add_argument("--index", choices=sorted(INDEXES), default="pypi")
    published.add_argument("--wait", type=int, metavar="MINUTES")
    try:
        run(parser.parse_args(argv))
    except (ReleaseError, urllib.error.URLError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
