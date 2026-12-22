"""The macOS native binding, and the loader that verifies libhkdfguard.dylib before mapping it."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import stat
import struct
import threading
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from hkdfguard.native.interop._macos_acl import AclWriteGrant
from hkdfguard.native.interop._native import BoundNativeLibrary, CpuArchitecture, LoadedLibrary, NativeLibraryNotFoundError, loaded_library
from hkdfguard.native.interop._unix import UnixFileStatus, UnixFileType, probe

_MH_MAGIC_64: Final = 0xFEEDFACF  # little-endian on arm64
_FAT_MAGIC: Final = 0xCAFEBABE  # big-endian
_FAT_MAGIC_64: Final = 0xCAFEBABF
_CPU_TYPE_ARM64: Final = 0x0100000C
_LC_ID_DYLIB: Final = 0xD


def _account_home() -> str | None:
    """The effective user's home folder from the account database, never ``$HOME``; ``None`` if there
    is no entry. ``pwd`` exists only on Unix, so it is imported here, where only the macOS loader runs."""
    import pwd  # noqa: PLC0415

    try:
        return pwd.getpwuid(os.geteuid()).pw_dir  # type: ignore[attr-defined,no-any-return,unused-ignore]
    except (KeyError, OSError):
        return None


def _read_start(path: str, limit: int) -> bytes:
    """Up to ``limit`` bytes from the start of the verified file, for its version."""
    try:
        with open(path, "rb") as file:
            return file.read(limit)
    except OSError as error:
        raise PermissionError(f"could not read '{path}' to find its version ({error})") from None


@dataclass(frozen=True)
class PathChoice:
    path: str
    is_system: bool


class MacOsNativeLibraryLoader:
    """Loads the macOS native library from one of its two install locations and nowhere else.

    1. **Location.** The system install, :attr:`SYSTEM_DIRECTORY`, whenever it exists; the per-user
       install, ``~/.hkdfguard/v1``, only when there is no system install - and never as a fallback
       when the system install fails a check or merely can't be examined. The home folder comes from
       the account database (``getpwuid``), never ``$HOME``, so whoever sets the process's environment
       can't choose where the library is loaded from.
    2. **Path integrity.** No component from the file up to / may be a symbolic link, or writable by
       anyone but its owner - except the system directories above an install, which may also be
       writable by wheel or admin when root owns them. A system install is root-owned throughout; a
       user install root- or user-owned. An extended ACL entry letting anyone else write is refused
       too: the mode bits don't show one.
    3. **Code signature.** Valid, and satisfying :attr:`CODE_REQUIREMENT` - signed by the HkdfGuard team.
       Then checked again with revocation enforced: a signing certificate or notarization macOS
       reports revoked is refused, while any other result (offline, say) lets the load continue
       (:meth:`verify_not_revoked`).
       Its version - ``LC_ID_DYLIB``'s current_version, which the signature covers - must be at least
       :attr:`MINIMUM_LIBRARY_VERSION`, so an older genuine release can't be planted in its place.
    4. **What dyld loaded.** Refuses if a DYLD_LIBRARY_PATH directory holds a :attr:`FILE_NAME`, and
       after dlopen asks dyld (dladdr) which file it mapped; anything else is unloaded and refused.
       So is a library whose file or install folders changed between the checks and the load
       (:meth:`verify_unchanged`): the path must have named one file throughout.

    Any failed check raises ``PermissionError``; there is no other fallback and no override.
    """

    FILE_NAME: Final = "libhkdfguard.dylib"
    REFUSED_DYLD_VARIABLES: Final = ("DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH",
                                     "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX")
    """The dyld variables whose presence alone refuses the load: each makes dyld inject code into this process,
    or load another file in place of a library it names - including the frameworks the HkdfGuard native library
    calls with every key. None is set on a production host."""
    SYSTEM_DIRECTORY: Final = "/Library/Application Support/HkdfGuard/v1"
    USER_DIRECTORY_UNDER_HOME: Final = ".hkdfguard/v1"
    TEAM_ID: Final = "MFW3T8R8J3"
    CODE_REQUIREMENT: Final = (
        'identifier "libhkdfguard" and anchor apple generic'
        " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"  # Developer ID CA
        " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"  # Developer ID Application leaf
        f' and certificate leaf[subject.OU] = "{TEAM_ID}"')
    MINIMUM_MAC_OS_MAJOR_VERSION: Final = 13
    MINIMUM_LIBRARY_VERSION: Final = (0 << 16) | (9 << 8) | 4
    """The oldest native library release this package loads, in Mach-O's packed form
    (major << 16 | minor << 8 | patch): 0.9.4. A release that fixes a security problem in the library
    raises it, so an older, genuinely signed copy can't be put back in its place."""
    VERSION_READ_LIMIT: Final = 64 * 1024
    """How much of the file is read to find its version."""
    PROBE_EXPORT: Final = "hkdfguard_wrap_dek"

    # wheel and admin may write to root-owned system directories - only these, above an install.
    _ADMINISTRATIVE_GROUPS: Final = frozenset({0, 80})
    _SHARED_SYSTEM_DIRECTORIES: Final = frozenset({"/", "/Library", "/Library/Application Support", "/Users"})
    # The library (0) and the install's own two folders - v1 (1) and HkdfGuard or .hkdfguard (2) -
    # which nothing but an install changes: see verify_unchanged.
    _INSTALL_DEPTH: Final = 2

    _lock: ClassVar = threading.Lock()
    _library: ClassVar[Any] = None

    @classmethod
    def system_path(cls) -> str:
        return f"{cls.SYSTEM_DIRECTORY}/{cls.FILE_NAME}"

    @classmethod
    def user_path(cls, home_directory: str) -> str:
        return f"{home_directory.rstrip('/')}/{cls.USER_DIRECTORY_UNDER_HOME}/{cls.FILE_NAME}"

    @classmethod
    def load(cls) -> Any:
        """Verifies and loads the installed library once per process. A failure isn't cached.

        :raises NativeLibraryNotFoundError: installed at neither location
        :raises PermissionError: the file or its location failed verification
        """
        with cls._lock:
            if cls._library is not None:
                return cls._library

            cls.require_supported_platform(CpuArchitecture.current(), platform.mac_ver()[0])
            choice = cls.choose_path(probe, cls.home_from_account(_account_home()))
            owners = [0] if choice.is_system else [0, os.geteuid()]  # type: ignore[attr-defined,unused-ignore]
            verified = cls.verify_location(choice.path, UnixFileStatus.of, owners)
            cls.verify_signature(choice.path, _check_code_signature)
            # Refused only for a definite revocation; offline, the load continues (as on Windows).
            cls.verify_not_revoked(choice.path, _check_code_signature_revocation)
            cls.require_minimum_version(choice.path, _read_start(choice.path, cls.VERSION_READ_LIMIT))
            cls.refuse_shadowing(os.environ.get, os.path.exists)

            library = ctypes.CDLL(choice.path, mode=os.RTLD_NOW | os.RTLD_LOCAL)  # type: ignore[attr-defined,unused-ignore]
            try:
                export = getattr(library, cls.PROBE_EXPORT, None)
                cls.verify_loaded_image(choice.path, _image_path(ctypes.cast(export, ctypes.c_void_p).value) if export else None)
                # The signature, the version and dyld each opened the path for themselves: only if
                # nothing on it changed in between was it one file they all saw.
                cls.verify_unchanged(verified, cls.verify_location(choice.path, UnixFileStatus.of, owners))
            except BaseException:
                _dlclose(library._handle)
                raise
            cls._library = library
            return library

    @staticmethod
    def home_from_account(home: str | None) -> str:
        """The per-user install's base: the home folder the account database gives this process's
        effective user, or ``""`` - no per-user install - if the lookup failed or gave anything but an
        absolute path."""
        return home if home is not None and home.startswith("/") else ""

    @staticmethod
    def format_version(version: int) -> str:
        """A packed Mach-O version as major.minor.patch."""
        return f"{version >> 16}.{(version >> 8) & 0xFF}.{version & 0xFF}"

    @classmethod
    def dylib_current_version(cls, data: bytes) -> int:
        """``LC_ID_DYLIB``'s current_version, read from the start of a Mach-O file: a thin arm64 image, or
        the arm64 slice of a fat one. ``data`` is at most the first :attr:`VERSION_READ_LIMIT` bytes.

        :raises ValueError: malformed, truncated, or not arm64
        """
        if len(data) < 4:
            raise ValueError("too short to be a Mach-O file")
        (magic,) = struct.unpack_from(">I", data, 0)
        if magic in (_FAT_MAGIC, _FAT_MAGIC_64):
            return cls._fat_arm64_version(data, wide=magic == _FAT_MAGIC_64)
        return cls._thin_arm64_version(data)

    @classmethod
    def _fat_arm64_version(cls, data: bytes, *, wide: bool) -> int:
        if len(data) < 8:
            raise ValueError("truncated fat header")
        (count,) = struct.unpack_from(">I", data, 4)
        entry_size = 32 if wide else 20
        if count * entry_size + 8 > len(data):
            raise ValueError(f"fat header lists {count} architectures, more than were read")
        for i in range(count):
            entry = 8 + i * entry_size
            (cputype,) = struct.unpack_from(">I", data, entry)
            if cputype != _CPU_TYPE_ARM64:
                continue
            (offset,) = struct.unpack_from(">Q" if wide else ">I", data, entry + 8)
            if offset >= len(data):
                raise ValueError(f"the arm64 slice starts at {offset}, beyond the {len(data)} bytes read")
            return cls._thin_arm64_version(data[offset:])
        raise ValueError("no arm64 slice")

    @staticmethod
    def _thin_arm64_version(data: bytes) -> int:
        header_size = 32  # mach_header_64
        if len(data) < header_size:
            raise ValueError("truncated Mach-O header")
        magic, cputype = struct.unpack_from("<II", data, 0)
        if magic != _MH_MAGIC_64:
            raise ValueError("not a 64-bit Mach-O file")
        if cputype != _CPU_TYPE_ARM64:
            raise ValueError("not an arm64 image")
        ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
        end = header_size + sizeofcmds
        if end > len(data):
            raise ValueError("load commands run past the bytes read")
        at = header_size
        for i in range(ncmds):
            if at + 8 > end:
                raise ValueError(f"load command {i} runs past the load commands")
            cmd, size = struct.unpack_from("<II", data, at)
            if size < 8 or size % 8 != 0 or at + size > end:
                raise ValueError(f"load command {i} has an invalid size {size}")
            if cmd == _LC_ID_DYLIB:
                # cmd, cmdsize, name offset, timestamp, current_version, compatibility_version
                if size < 24:
                    raise ValueError("LC_ID_DYLIB is too short")
                (version,) = struct.unpack_from("<I", data, at + 16)
                return int(version)
            at += size
        raise ValueError("no LC_ID_DYLIB load command")

    @classmethod
    def require_minimum_version(cls, path: str, data: bytes) -> None:
        """Refuses a library whose version, read from ``data`` (the start of the verified file at
        ``path``), is missing, unreadable or below :attr:`MINIMUM_LIBRARY_VERSION`.

        :raises PermissionError: it is
        """
        try:
            version = cls.dylib_current_version(data)
        except ValueError as error:
            raise PermissionError(f"Could not read the version of the HkdfGuard native library '{path}' ({error}); refusing to load it.") from None
        if version < cls.MINIMUM_LIBRARY_VERSION:
            raise PermissionError(f"'{path}' is HkdfGuard native library version {cls.format_version(version)}, older than the minimum this "
                                  f"package accepts ({cls.format_version(cls.MINIMUM_LIBRARY_VERSION)}); install a current release.")

    @classmethod
    def require_supported_platform(cls, architecture: CpuArchitecture, os_version: str) -> None:
        """An arm64 process (the library is Apple silicon only) on macOS 13 or later.

        :raises OSError: either requirement is not met (an ``OSError`` with errno ENOTSUP)
        """
        if architecture is not CpuArchitecture.ARM64:
            hint = (" - an Intel Mac, or an x64 Python running under Rosetta; on Apple silicon, use an arm64 Python."
                    if architecture is CpuArchitecture.X64 else ".")
            raise OSError(errno.ENOTSUP, "The HkdfGuard native library requires Apple silicon: an arm64 process on an arm64 Mac. "
                                         f"This process is {architecture.value}{hint}")

        major = int("".join(c for c in os_version.split(".", maxsplit=1)[0] if c.isdigit()) or 0)
        if major < cls.MINIMUM_MAC_OS_MAJOR_VERSION:
            raise OSError(errno.ENOTSUP, f"The HkdfGuard native library requires macOS {cls.MINIMUM_MAC_OS_MAJOR_VERSION} or later; "
                                         f"this is macOS {os_version}.")

    @classmethod
    def choose_path(cls, probe: Callable[[str], int], home_directory: str) -> PathChoice:
        """The system install if it exists, otherwise the user install. ``probe`` returns lstat's
        errno for a path (0 if it exists), so "can't look" is never mistaken for "not there".

        :raises NativeLibraryNotFoundError: neither exists
        :raises PermissionError: an install location could not be examined
        """
        if cls._is_present(cls.system_path(), probe, "system-wide"):
            return PathChoice(cls.system_path(), True)

        user = cls.user_path(home_directory)
        # Only an absolute home: a relative one would resolve against the working directory.
        if home_directory.startswith("/") and cls._is_present(user, probe, "per-user"):
            return PathChoice(user, False)

        raise NativeLibraryNotFoundError(f"The HkdfGuard native library is not installed. Install it at '{cls.system_path()}' "
                                         f"(system-wide) or '{user}' (this user); it is never loaded from anywhere else.")

    @staticmethod
    def _is_present(path: str, probe: Callable[[str], int], kind: str) -> bool:
        error = probe(path)
        if error == 0:
            return True
        if error in (errno.ENOENT, errno.ENOTDIR):
            return False
        raise PermissionError(f"Could not tell whether the {kind} HkdfGuard native library '{path}' exists (lstat failed with errno {error}); "
                              "refusing to guess or to fall back to another location.")

    @classmethod
    def refuse_shadowing(cls, get_environment_variable: Callable[[str], str | None], exists: Callable[[str], bool]) -> None:
        """Refuses before anything is loaded if one of :attr:`REFUSED_DYLD_VARIABLES` is set, or a
        DYLD_LIBRARY_PATH directory holds a :attr:`FILE_NAME`.

        A guard against a misconfigured environment, not against whoever controls it: dyld acts on these
        variables when the process starts, so code they injected has already run - and can hide - by the
        time this looks. Running the host with the Hardened Runtime, which makes dyld ignore them, is what
        keeps that code out."""
        for name in cls.REFUSED_DYLD_VARIABLES:
            if get_environment_variable(name):
                raise PermissionError(f"{name} is set, so dyld may inject code into this process or substitute a library the HkdfGuard "
                                      f"native library uses; refusing to load it. Unset {name}.")
        search_path = get_environment_variable("DYLD_LIBRARY_PATH")
        if not search_path:
            return
        for directory in filter(None, search_path.split(":")):
            candidate = f"{directory.rstrip('/')}/{cls.FILE_NAME}"
            if exists(candidate):
                raise PermissionError(f"'{candidate}' is on DYLD_LIBRARY_PATH and would be loaded in place of the verified HkdfGuard native "
                                      "library; refusing to load. Remove it from DYLD_LIBRARY_PATH.")

    @classmethod
    def verify_loaded_image(cls, expected_path: str, loaded_path: str | None) -> None:
        """The file dyld reports having loaded is the one that was verified."""
        if loaded_path is None:
            raise PermissionError(f"The library loaded for '{expected_path}' has no '{cls.PROBE_EXPORT}' export, or dyld cannot say where it "
                                  "came from; it is not the HkdfGuard native library and has been unloaded.")
        if loaded_path != expected_path:
            raise PermissionError(f"dyld loaded '{loaded_path}' in place of the verified '{expected_path}' (DYLD_LIBRARY_PATH, most likely); "
                                  "it has been unloaded and the HkdfGuard native library was not loaded.")

    @classmethod
    def verify_location(cls, path: str, get_status: Callable[[str], UnixFileStatus], trusted_owners: Collection[int]) -> dict[str, UnixFileStatus]:
        """The file and every parent up to /: not a symbolic link, owned by a trusted owner, and not
        writable by anyone else.

        :returns: what was seen at each of them, the file first - for :meth:`verify_unchanged`
        """
        file = get_status(path)
        if file.type is not UnixFileType.REGULAR_FILE:
            raise PermissionError(f"'{path}' is not a regular file (it is a {file.type.value}).")
        cls.verify_component(path, file, trusted_owners)
        seen = {path: file}

        directory = cls.parent_of(path)
        while directory is not None:
            status = get_status(directory)
            if status.type is not UnixFileType.DIRECTORY:
                raise PermissionError(f"'{directory}' is not a directory (it is a {status.type.value}); the library is only loaded through a "
                                      "real path.")
            cls.verify_component(directory, status, trusted_owners)
            seen[directory] = status
            directory = cls.parent_of(directory)
        return seen

    @classmethod
    def verify_unchanged(cls, verified: dict[str, UnixFileStatus], loaded: dict[str, UnixFileStatus]) -> None:
        """Refuses a library whose path changed between the checks and the load: ``verified`` is what
        :meth:`verify_location` saw before the signature and version were checked, ``loaded`` what it
        sees once dyld has mapped the file.

        The checks and dyld each open the path for themselves, so whoever can write to the install
        folder - the user themselves, for a per-user install - could show the checks the genuine
        library and dyld another. Every component must still be the same file (device and inode);
        and the library and the install's own folders (:attr:`_INSTALL_DEPTH`) must not have changed
        at all meanwhile: replacing a file, or moving one away and back, changes its ctime and its
        folder's, which only root can set back. The folders above are shared and change for
        unrelated reasons, so only their identity is compared.

        A library refused here has already run its initializers: the refusal keeps keys and plaintext from it, and
        is no substitute for an install folder only root can write to.

        :raises PermissionError: something changed; try again once the install is settled
        """
        for depth, (path, before) in enumerate(verified.items()):
            after = loaded.get(path)
            same = after is not None and (after.device, after.inode) == (before.device, before.inode)
            if same and depth <= cls._INSTALL_DEPTH:
                same = after == before
            if not same:
                raise PermissionError(f"'{path}' changed while the HkdfGuard native library was being verified and loaded, so the file "
                                      "that was loaded may not be the one that was verified; it has been unloaded. If the library was "
                                      "being installed or updated, try again.")

    @classmethod
    def verify_component(cls, path: str, status: UnixFileStatus, trusted_owners: Collection[int]) -> None:
        # Root owns the system directories above every install.
        if status.owner_id != 0 and status.owner_id not in trusted_owners:
            owners = "root" if len(trusted_owners) == 1 else "root or the current user"
            raise PermissionError(f"'{path}' is owned by uid {status.owner_id}; the HkdfGuard native library is only loaded from a location "
                                  f"owned by {owners}.")

        if status.mode & stat.S_IWOTH:
            raise PermissionError(f"'{path}' is writable by every user; the HkdfGuard native library is only loaded from a location only its "
                                  "owner can modify.")

        if status.mode & stat.S_IWGRP and not (status.owner_id == 0 and status.group_id in cls._ADMINISTRATIVE_GROUPS
                                               and path in cls._SHARED_SYSTEM_DIRECTORIES):
            raise PermissionError(f"'{path}' is writable by group {status.group_id}; the HkdfGuard native library is only loaded from a location "
                                  "only its owner can modify (administrators may also write only to the system directories above an install: "
                                  f"{', '.join(sorted(cls._SHARED_SYSTEM_DIRECTORIES))}).")

        # An extended ACL entry grants what the mode bits don't show; the same rule applies to it.
        for grant in status.acl_write_grants:
            allowed = (grant.id in cls._ADMINISTRATIVE_GROUPS and path in cls._SHARED_SYSTEM_DIRECTORIES if grant.is_group
                       else grant != AclWriteGrant.UNKNOWN and grant.id in trusted_owners)
            if not allowed:
                raise PermissionError(f"'{path}' has an access control list entry that lets {grant} change it; the HkdfGuard native library is "
                                      "only loaded from a location only its owner can modify. Remove the entry (chmod -a).")

    CERTIFICATE_REVOKED: Final = -67820
    """errSecCertificateRevoked: a certificate in the signer's chain was revoked."""
    NOTARIZATION_REVOKED: Final = -66992
    """errSecCSRevokedNotarization: Apple's notarization service reports the code revoked."""
    TRUST_POLICY_CERTIFICATE_REVOKED: Final = -2147409652
    """CSSMERR_TP_CERT_REVOKED: the same verdict as the older trust policy reports it."""

    @classmethod
    def verify_not_revoked(cls, path: str, check_with_revocation: Callable[[str, str], int]) -> None:
        """Refuses the library if macOS definitively reports its signing certificate, or its
        notarization, revoked: ``check_with_revocation`` is the signature check again with
        kSecCSEnforceRevocationChecks, returning its OSStatus. Run after :meth:`verify_signature`, so
        any other failure here - the revocation servers unreachable, most often - only means
        revocation couldn't be checked, and the load continues, as on Windows, so a host with no
        network still starts."""
        status = check_with_revocation(path, cls.CODE_REQUIREMENT)
        if status in {cls.CERTIFICATE_REVOKED, cls.NOTARIZATION_REVOKED, cls.TRUST_POLICY_CERTIFICATE_REVOKED}:
            raise PermissionError(f"'{path}' is signed with a certificate, or notarized under a ticket, that has been revoked (OSStatus "
                                  f"{status}); refusing to load it. Install a current release.")

    @classmethod
    def verify_signature(cls, path: str, check_signature: Callable[[str, str], int]) -> None:
        """``check_signature`` returns 0 (errSecSuccess) when the signature is valid and satisfies the
        requirement, else the OSStatus."""
        status = check_signature(path, cls.CODE_REQUIREMENT)
        if status != 0:
            raise PermissionError(f"'{path}' is not validly signed by the HkdfGuard team ({cls.TEAM_ID}); code signature check failed with "
                                  f"OSStatus {status}.")

    @staticmethod
    def parent_of(path: str) -> str | None:
        """macOS paths are '/'-separated whatever platform runs the tests; ``None`` above /."""
        if path == "/":
            return None
        slash = path.rstrip("/").rfind("/")
        return "/" if slash <= 0 else path[:slash]


# --- macOS system calls (bound on first use) ------------------------------------------------------

def _lib_system() -> Any:
    # The libSystem this process already runs on, never one loaded now: RTLD_NOLOAD fails rather than
    # load, so DYLD_LIBRARY_PATH can't put another libSystem.B.dylib in its place (L1).
    return ctypes.CDLL("/usr/lib/libSystem.B.dylib", mode=os.RTLD_NOLOAD | os.RTLD_NOW)


def _dlclose(handle: int) -> None:
    library = _lib_system()
    library.dlclose.argtypes = [ctypes.c_void_p]
    library.dlclose(handle)


class _DlInfo(ctypes.Structure):
    _fields_ = [("dli_fname", ctypes.c_char_p), ("dli_fbase", ctypes.c_void_p), ("dli_sname", ctypes.c_char_p),
                ("dli_saddr", ctypes.c_void_p)]


def _image_path(address: int | None) -> str | None:
    """dladdr: the file dyld actually mapped the code at ``address`` from."""
    library = _lib_system()
    library.dladdr.argtypes = [ctypes.c_void_p, ctypes.POINTER(_DlInfo)]
    info = _DlInfo()
    if not address or not library.dladdr(address, ctypes.byref(info)) or not info.dli_fname:
        return None
    file_name: bytes = info.dli_fname
    return file_name.decode("utf-8")


_CHECK_ALL_ARCHITECTURES: Final = 1
_STRICT_VALIDATE: Final = 1 << 4
_ENFORCE_REVOCATION_CHECKS: Final = 1 << 30


def _check_code_signature_revocation(path: str, requirement_text: str) -> int:
    """:func:`_check_code_signature` with kSecCSEnforceRevocationChecks: the signing certificate's
    revocation is checked over the network, whatever the system preference. Which results refuse the
    load is :meth:`MacOsNativeLibraryLoader.verify_not_revoked`'s to say."""
    return _check_code_signature(path, requirement_text, _CHECK_ALL_ARCHITECTURES | _STRICT_VALIDATE | _ENFORCE_REVOCATION_CHECKS)


def _check_code_signature(path: str, requirement_text: str, flags: int = _CHECK_ALL_ARCHITECTURES | _STRICT_VALIDATE) -> int:
    """SecStaticCodeCheckValidity against ``requirement_text``, for every architecture, strictly."""
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    void_p = ctypes.c_void_p
    core.CFURLCreateFromFileSystemRepresentation.argtypes = [void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_ubyte]
    core.CFURLCreateFromFileSystemRepresentation.restype = void_p
    core.CFStringCreateWithCString.argtypes = [void_p, ctypes.c_char_p, ctypes.c_uint32]
    core.CFStringCreateWithCString.restype = void_p
    core.CFRelease.argtypes = [void_p]
    security.SecStaticCodeCreateWithPath.argtypes = [void_p, ctypes.c_uint32, ctypes.POINTER(void_p)]
    security.SecRequirementCreateWithString.argtypes = [void_p, ctypes.c_uint32, ctypes.POINTER(void_p)]
    security.SecStaticCodeCheckValidity.argtypes = [void_p, ctypes.c_uint32, void_p]

    references: list[int] = []
    try:
        encoded = path.encode("utf-8")
        url = core.CFURLCreateFromFileSystemRepresentation(None, encoded, len(encoded), 0)
        if not url:
            return -1
        references.append(url)

        code = void_p()
        status = int(security.SecStaticCodeCreateWithPath(url, 0, ctypes.byref(code)))
        if code.value:
            references.append(code.value)
        if status != 0:
            return status

        text = core.CFStringCreateWithCString(None, requirement_text.encode("utf-8"), 0x08000100)  # kCFStringEncodingUTF8
        if not text:
            return -1
        references.append(text)

        requirement = void_p()
        status = int(security.SecRequirementCreateWithString(text, 0, ctypes.byref(requirement)))
        if requirement.value:
            references.append(requirement.value)
        if status != 0:
            return status

        return int(security.SecStaticCodeCheckValidity(code, flags, requirement))
    finally:
        for reference in reversed(references):
            core.CFRelease(reference)


class MacOsNativeLibrary(BoundNativeLibrary):
    """Binds libhkdfguard.dylib, which holds each service's KEK as its own Secure Enclave key,
    loaded only after the checks in :class:`MacOsNativeLibraryLoader`. No call creates a KEK: run
    ``hkdfguard provision --service-name <name>`` first."""

    PLATFORM = "darwin"

    def _load(self) -> LoadedLibrary:
        handle = MacOsNativeLibraryLoader.load()
        version = MacOsNativeLibraryLoader.dylib_current_version(_read_start(handle._name, MacOsNativeLibraryLoader.VERSION_READ_LIMIT))
        return loaded_library(handle, ((version >> 16) & 0xFFFF, (version >> 8) & 0xFF, version & 0xFF))
