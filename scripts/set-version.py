"""Sets the release version everywhere it is written: the root and every packages/*/pyproject.toml.

    python scripts/set-version.py 1.0.0

Each file's ``[project]`` version becomes the one given, and every dependency on a sibling
distribution (a ``hkdfguard-*`` name in ``[project] dependencies``) is pinned to it exactly
(``hkdfguard-cache==1.0.0``). The twenty-three distributions are released together and tested
together, so one is never installed beside a sibling of another release: upgrading the metapackage,
or any one component, upgrades every sibling it needs. ``scripts/check-dist.py`` refuses a build
whose pins differ from its version.

Only those lines are changed; the files' layout and comments are kept. Run ``uv lock`` afterwards.
Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?$")
_PROJECT_VERSION = re.compile(r'^(version = ")[^"]*(")$', re.MULTILINE)
# A sibling in a dependencies array: one per line, quoted, with or without a pin already.
_SIBLING = re.compile(r'^(    "hkdfguard-[a-z0-9-]+)(?:==[^";]*)?(",?)$', re.MULTILINE)


def pyproject_files() -> list[Path]:
    return [ROOT / "pyproject.toml", *sorted(ROOT.glob("packages/*/pyproject.toml"))]


def project_table(text: str) -> tuple[int, int]:
    """Where the ``[project]`` table starts and ends in ``text``."""
    start = text.index("[project]\n")
    following = re.search(r"^\[", text[start + 1:], re.MULTILINE)
    return start, len(text) if following is None else start + 1 + following.start()


def set_version(text: str, version: str) -> str:
    """``text`` with its ``[project]`` version set and its sibling dependencies pinned to ``version``."""
    start, end = project_table(text)
    table, count = _PROJECT_VERSION.subn(rf"\g<1>{version}\g<2>", text[start:end])
    if count != 1:
        raise ValueError(f"expected one version line in [project], found {count}.")
    table = _SIBLING.sub(rf"\g<1>=={version}\g<2>", table)
    return text[:start] + table + text[end:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version", help="the release version, e.g. 1.0.0")
    arguments = parser.parse_args()
    if _VERSION.fullmatch(arguments.version) is None:
        print(f"'{arguments.version}' is not a release version such as 1.0.0, 1.0.0rc1 or 1.0.0.dev1.", file=sys.stderr)
        return 1

    for path in pyproject_files():
        text = path.read_text(encoding="utf-8")
        try:
            updated = set_version(text, arguments.version)
        except ValueError as error:
            print(f"{path.relative_to(ROOT)}: {error}", file=sys.stderr)
            return 1
        if updated != text:
            path.write_text(updated, encoding="utf-8")
            print(f"updated {path.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
