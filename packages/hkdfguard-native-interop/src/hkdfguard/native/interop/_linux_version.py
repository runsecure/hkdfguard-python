"""Which release the installed Linux library is, and the oldest one accepted.

Unlike the Windows and macOS libraries, libhkdfguard.so.1 carries no version of its own that this
package can read: the file is installed under its SONAME, and no signature covers it. What records its
version is the package manager, so the loader reads it from there: dpkg's status file, which is root's,
like the library; or, where dpkg has no record of it, rpm, asked which installed package owns the file.
A library neither has an installed record of - copied into place by hand, or installed by another
package manager - has no version that can be established, and is refused.

Everything here takes its input as arguments, so it is tested on every platform."""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Final

from hkdfguard.native.interop._native import CpuArchitecture

PACKAGE_NAME: Final = "libhkdfguard1"
"""The Debian package that installs the library."""

RPM_PACKAGE_NAMES: Final = ("hkdfguard-libs", PACKAGE_NAME)
"""The RPM packages that install it: Fedora-family distributions' hkdfguard-libs, and SUSE's
libhkdfguard1 (named after the SONAME)."""

RPM_QUERY_FORMAT: Final = "%{NAME} %{VERSION}\n"
"""What rpm prints for each package that owns a file: its name and version (without the release), one per
line."""

MINIMUM_LIBRARY_VERSION: Final = (0, 9, 4)
"""The oldest Linux native library release this package loads: 0.9.4, the first with native encrypt and
decrypt, wrapped-key sessions and the current wrapped-payload format. A release that fixes a security
issue raises it, so a host still carrying an older package is refused rather than used."""

_ARCHITECTURES: Final = {CpuArchitecture.X64: "amd64", CpuArchitecture.ARM64: "arm64"}
_VERSION: Final = re.compile(r"([0-9]{1,5})\.([0-9]{1,5})\.([0-9]{1,5})(?![0-9])(~?)")


def package_architecture(architecture: CpuArchitecture) -> str:
    """dpkg's name for ``architecture``, which is the architecture of the library this process can
    load; ``""`` for one the library isn't built for."""
    return _ARCHITECTURES.get(architecture, "")


def installed_package_version(status: bytes, name: str, architecture: str) -> str | None:
    """The Version, in the contents of dpkg's status file, of the package ``name`` for
    ``architecture``, if its stanza says it is installed.

    dpkg's Status is "want flag state": only the error flag (ok, not reinstreq) and the state
    (installed: not half-unpacked, not removed with its configuration left behind) say what is on disk.
    The selection (install, hold, deinstall, purge) is only what apt is to do next - a held package is
    as installed as any other - so it is not checked."""
    if not name or not architecture:
        return None
    # Stanzas are separated by blank lines; a field is "Name: value" at the start of a line, and a line
    # that starts with a space or tab continues the field above it.
    for stanza in status.replace(b"\r\n", b"\n").split(b"\n\n"):
        if name.encode("ascii") not in stanza:
            continue
        fields = _fields(stanza)
        if fields.get("Package") != name or fields.get("Architecture") != architecture:
            continue
        state = fields.get("Status", "").split()
        version = fields.get("Version", "")
        return version if len(state) == 3 and state[1:] == ["ok", "installed"] and version else None
    return None


def _fields(stanza: bytes) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in stanza.decode("utf-8", "replace").split("\n"):
        if not line or line[0] in " \t":
            continue
        key, colon, value = line.partition(":")
        if not colon:
            continue
        if key in fields:
            # dpkg never writes a field twice; a stanza that does can't be trusted to mean what its
            # first, or its last, copy says.
            return {}
        fields[key] = value.strip()
    return fields


def rpm_owner_version(output: str, names: Collection[str] = RPM_PACKAGE_NAMES) -> str | None:
    """The version of the one package that owns the library, from what rpm printed with
    :data:`RPM_QUERY_FORMAT`, when that is one of ``names``. Several owners, another package, or
    anything that isn't "name version" is no version."""
    lines = output.rstrip("\n").split("\n")
    if len(lines) != 1:
        return None
    fields = lines[0].split()
    return fields[1] if len(fields) == 2 and fields[0] in names else None


def parse_package_version(text: str) -> tuple[tuple[int, int, int], bool] | None:
    """major.minor.patch from a Debian package version ([epoch:]upstream[-revision]), and whether it is
    a pre-release: an upstream version continuing with ``~``, which sorts before the plain one (0.9.4~rc1
    is older than 0.9.4). Anything else after the patch number (+build, a fourth field) is at or after
    it and is ignored. ``None`` if it can't be read."""
    _, colon, after_epoch = text.partition(":")
    upstream = after_epoch if colon else text
    upstream = upstream.rpartition("-")[0] if "-" in upstream else upstream
    match = _VERSION.match(upstream)
    if match is None:
        return None
    version = (int(match[1]), int(match[2]), int(match[3]))
    return (version, bool(match[4])) if max(version) <= 0xFFFF else None


def require_package_version(path: str, architecture: str, text: str | None) -> None:
    """Refuses the library at ``path`` unless ``text`` - its installed package's version, from dpkg or
    rpm, or ``None`` for no record - is :data:`MINIMUM_LIBRARY_VERSION` or later.

    :raises PermissionError: it isn't
    """
    minimum = ".".join(map(str, MINIMUM_LIBRARY_VERSION))
    if text is None:
        raise PermissionError(f"'{path}' exists, but neither dpkg nor rpm records it as installed by the {PACKAGE_NAME} package for "
                              f"{architecture} (hkdfguard-libs on Fedora-family RPM distributions), so its version can't be established; this "
                              f"package accepts only version {minimum} or later. Install the {PACKAGE_NAME} package.")
    parsed = parse_package_version(text)
    if parsed is None:
        raise PermissionError(f"The installed {PACKAGE_NAME} package's version, {text!r}, is not one this package can read (expected "
                              f"major.minor.patch), so '{path}' can't be shown to be version {minimum} or later.")
    version, prerelease = parsed
    if version < MINIMUM_LIBRARY_VERSION or (version == MINIMUM_LIBRARY_VERSION and prerelease):
        raise PermissionError(f"'{path}' is HkdfGuard native library version {text} (the installed {PACKAGE_NAME} package), older than the "
                              f"minimum this package accepts ({minimum}); install a current release.")
