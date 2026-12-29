"""Checks the built distributions before they are published.

    uv build --all-packages --out-dir dist
    python scripts/check-dist.py dist [--tag v1.0.0]

Refuses to pass unless, for hkdfguard and the twenty-three hkdfguard-* distributions:

* each has exactly one wheel and one sdist, and nothing else is in the directory;
* every one has the same version, and with ``--tag`` that version is the tag without its ``v``;
* every wheel carries the licence text and a README as its description, and each of its
  dependencies on a sibling distribution names one that is being published, pinned exactly to the
  build's version (``hkdfguard-cache==1.0.0``, as ``scripts/set-version.py`` writes it): the
  distributions are released and tested together, so upgrading one must upgrade the siblings it
  needs, and no mix of releases is ever installed;
* every wheel installs only its own subpackage - ``hkdfguard-cache-awssecretsmanager`` only under
  ``hkdfguard/cache/awssecretsmanager/``, and ``hkdfguard-cache`` nothing under another
  distribution's subpackage; no wheel installs a top-level ``hkdfguard/__init__.py`` (it would turn
  the shared namespace into a regular package and break every sibling), and no two wheels install
  the same file.
* the hkdfguard metapackage depends on every component and installs no files of its own;
* every sdist holds only its ``pyproject.toml``, ``README.md`` and ``LICENSE``, the ``PKG-INFO`` and
  ``.gitignore`` the backend adds, and - for a component - its own subpackage under ``src/``: no
  tests, which can't run from an sdist, and no test data, certificates and keys among it.

Standard library only, so it runs before anything is installed.
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import zipfile
from collections import defaultdict
from email.parser import Parser
from pathlib import Path

EXPECTED = {
    "hkdfguard",
    "hkdfguard-abstractions",
    "hkdfguard-cache",
    "hkdfguard-cache-awssecretsmanager",
    "hkdfguard-cache-azurekeyvault",
    "hkdfguard-cache-googlesecretmanager",
    "hkdfguard-cache-hashicorpvault",
    "hkdfguard-cache-jsonsecretsfile",
    "hkdfguard-cryptoprovider-managed",
    "hkdfguard-cryptoprovider-pipelineagent",
    "hkdfguard-dataencryptionkey",
    "hkdfguard-diagnostics",
    "hkdfguard-integration-configurationresolver",
    "hkdfguard-integration-hashicorpvault",
    "hkdfguard-native",
    "hkdfguard-native-interop",
    "hkdfguard-options",
    "hkdfguard-options-certificate",
    "hkdfguard-pipeline",
    "hkdfguard-pipeline-awssecretsmanager",
    "hkdfguard-pipeline-azurekeyvault",
    "hkdfguard-pipeline-googlesecretmanager",
    "hkdfguard-pipeline-hashicorpvault",
    "hkdfguard-securefile",
}
WHEEL = re.compile(r"^(?P<name>[A-Za-z0-9_]+)-(?P<version>[^-]+)-py3-none-any\.whl$")
SDIST = re.compile(r"^(?P<name>[A-Za-z0-9_]+)-(?P<version>.+)\.tar\.gz$")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def subpackage(name: str) -> str:
    """The folder a component installs into: hkdfguard-cache-awssecretsmanager's is
    hkdfguard/cache/awssecretsmanager/."""
    return "hkdfguard/" + name.removeprefix("hkdfguard-").replace("-", "/") + "/"


SUBPACKAGES = {name: subpackage(name) for name in EXPECTED - {"hkdfguard"}}
# Only the name: the rest of the requirement is sliced off after it, so the pattern has nothing to backtrack over.
_REQUIREMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def check_installs_only_its_subpackage(wheel_name: str, name: str, member: str) -> str | None:
    """Why ``member`` doesn't belong in component ``name``'s wheel, or ``None``."""
    own = SUBPACKAGES[name]
    if not member.startswith(own):
        return f"{wheel_name}: installs {member}, outside its own subpackage {own}."
    deeper = [other for other, folder in SUBPACKAGES.items() if other != name and folder.startswith(own) and member.startswith(folder)]
    if deeper:
        return f"{wheel_name}: installs {member}, which belongs to {deeper[0]}."
    return None


Found = dict[str, tuple[str, Path]]


def collect(directory: Path, problems: list[str]) -> tuple[Found, Found]:
    """The wheel and sdist of each distribution in ``directory``, by normalized name."""
    wheels: Found = {}
    sdists: Found = {}
    for path in sorted(directory.iterdir()):
        if path.name == ".gitignore":  # uv build writes one into its output directory
            continue
        if (match := WHEEL.match(path.name)) is not None:
            kind, target = "wheel", wheels
        elif (match := SDIST.match(path.name)) is not None:
            kind, target = "sdist", sdists
        else:
            problems.append(f"{path.name}: not a wheel or sdist of this project.")
            continue
        name = normalize(match["name"])
        if name in target:
            problems.append(f"{name}: more than one {kind}.")
        target[name] = (match["version"], path)
    return wheels, sdists


def check_completeness(wheels: Found, sdists: Found, tag: str | None, problems: list[str]) -> None:
    for label, found in (("wheel", wheels), ("sdist", sdists)):
        problems.extend(f"{missing}: no {label}." for missing in sorted(EXPECTED - found.keys()))
        problems.extend(f"{extra}: unexpected {label}." for extra in sorted(found.keys() - EXPECTED))

    versions = {version for version, _ in [*wheels.values(), *sdists.values()]}
    if len(versions) > 1:
        problems.append(f"distributions disagree on the version: {', '.join(sorted(versions))}.")
    if tag is not None and versions != {tag.removeprefix("v")}:
        problems.append(f"tag {tag} requires version {tag.removeprefix('v')}; the build has {', '.join(sorted(versions)) or 'none'}.")


def check_requirements(wheel_name: str, requirements: list[str], version: str, problems: list[str]) -> set[str]:
    """The distributions ``requirements`` name; each sibling must be published, and pinned exactly to ``version``."""
    dependencies = set()
    for requirement in requirements:
        stripped = requirement.strip()
        match = _REQUIREMENT_NAME.match(stripped)
        if match is None:
            problems.append(f"{wheel_name}: can't read the requirement {requirement!r}.")
            continue
        rest = stripped[match.end():]
        dependency = normalize(match[0])
        dependencies.add(dependency)
        if not dependency.startswith("hkdfguard"):
            continue
        if dependency not in EXPECTED:
            problems.append(f"{wheel_name}: requires {dependency}, which this project does not publish.")
        elif rest.replace(" ", "") != f"=={version}":
            problems.append(f"{wheel_name}: requires {requirement!r}; a sibling must be pinned to exactly =={version}, "
                            "the build's version (scripts/set-version.py writes the pins).")
    return dependencies


def check_wheel(path: Path, version: str, installed: dict[str, list[str]], problems: list[str]) -> None:
    with zipfile.ZipFile(path) as wheel:
        names = wheel.namelist()
        metadata_name = next((n for n in names if n.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            problems.append(f"{path.name}: no METADATA.")
            return
        metadata = Parser().parsestr(wheel.read(metadata_name).decode("utf-8"))

    if not any(n.endswith(".dist-info/licenses/LICENSE") for n in names):
        problems.append(f"{path.name}: the licence text is not in the wheel.")
    if not str(metadata.get_payload()).strip():
        problems.append(f"{path.name}: no README as the long description.")
    if metadata["License-Expression"] != "MPL-2.0":
        problems.append(f"{path.name}: License-Expression is {metadata['License-Expression']!r}, not 'MPL-2.0'.")

    name = normalize(metadata["Name"])
    dependencies = check_requirements(path.name, metadata.get_all("Requires-Dist") or [], version, problems)

    if name == "hkdfguard" and dependencies != EXPECTED - {"hkdfguard"}:
        problems.append(f"{path.name}: metapackage dependencies must be exactly the twenty-three components.")

    for member in names:
        if ".dist-info/" in member:
            continue
        if name == "hkdfguard":
            problems.append(f"{path.name}: metapackage unexpectedly installs {member}.")
        elif name in SUBPACKAGES and (problem := check_installs_only_its_subpackage(path.name, name, member)) is not None:
            problems.append(problem)
        installed[member].append(path.name)
        if member == "hkdfguard/__init__.py":
            problems.append(f"{path.name}: installs hkdfguard/__init__.py, which breaks the shared namespace package.")


SDIST_FILES = frozenset({"PKG-INFO", "pyproject.toml", "README.md", "LICENSE", ".gitignore"})
SDIST_REQUIRED = frozenset({"PKG-INFO", "pyproject.toml", "README.md", "LICENSE"})


def check_sdist(path: Path, name: str, problems: list[str]) -> None:
    with tarfile.open(path) as sdist:
        files = [m.name for m in sdist.getmembers() if not m.isdir()]
    shipped = {member.partition("/")[2] for member in files}
    problems.extend(f"{path.name}: {'the licence text' if missing == 'LICENSE' else missing} is not in the sdist."
                    for missing in sorted(SDIST_REQUIRED - shipped))
    for member in sorted(shipped - SDIST_FILES):
        if name in SUBPACKAGES and member.startswith("src/"):
            if (problem := check_installs_only_its_subpackage(path.name, name, member.removeprefix("src/"))) is not None:
                problems.append(problem.replace(f"installs {member.removeprefix('src/')}", f"ships {member}", 1))
            continue
        allowed = "its own subpackage under src/, " if name in SUBPACKAGES else ""
        problems.append(f"{path.name}: ships {member}; an sdist holds only {allowed}pyproject.toml, README.md and LICENSE.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--tag", help="the release tag, e.g. v1.0.0; every distribution's version must equal it")
    arguments = parser.parse_args()

    problems: list[str] = []
    wheels, sdists = collect(arguments.directory, problems)
    check_completeness(wheels, sdists, arguments.tag, problems)

    installed: dict[str, list[str]] = defaultdict(list)
    for version, path in sorted(wheels.values(), key=lambda entry: entry[1].name):
        check_wheel(path, version, installed, problems)
    problems.extend(f"{member}: installed by more than one wheel ({', '.join(owners)})."
                    for member, owners in sorted(installed.items()) if len(owners) > 1)
    for name, (_, path) in sorted(sdists.items(), key=lambda entry: entry[1][1].name):
        check_sdist(path, name, problems)

    if problems:
        print(f"{len(problems)} problem(s) in {arguments.directory}:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1

    versions = sorted({version for version, _ in wheels.values()})
    print(f"OK: {len(wheels)} wheels and {len(sdists)} sdists, version {', '.join(versions)}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
