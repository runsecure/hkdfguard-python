"""Key ring settings as plain data: read from configuration, validated, then applied to a builder."""

from __future__ import annotations

import ntpath
import os
import re
import sys
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from enum import IntEnum
from typing import ClassVar, Self

from hkdfguard.abstractions import AeadAlgorithm, EphemeralKeyStorage, KeyVersions, ServiceNames
from hkdfguard.dataencryptionkey import KeyRingBuilder

_INTEGER: re.Pattern[str] = re.compile(r"[+-]?\d+")


@dataclass(frozen=True)
class KeyFileOptions:
    """One :meth:`KeyRingBuilder.with_key_file` registration: a version paired with the path to its
    wrapped DEK file on disk, and optionally the key's algorithm. The path must be fully qualified -
    from ``/``, or on Windows a drive and root or a UNC path - so the file a service opens doesn't
    depend on the directory it was started in."""

    version: int
    path: str | os.PathLike[str]
    algorithm: AeadAlgorithm | None = None
    """The key's algorithm (``"Aes256Gcm"`` or ``"ChaCha20Poly1305"`` in configuration). ``None``
    takes :attr:`HkdfGuardOptions.algorithm`."""


class OptionsValidationError(ValueError):
    """:class:`HkdfGuardOptions` that break one or more rules. :attr:`failures` lists every one."""

    def __init__(self, failures: Sequence[str]) -> None:
        self.failures: tuple[str, ...] = tuple(failures)
        super().__init__("HkdfGuard options are invalid: " + " ".join(self.failures))


@dataclass
class HkdfGuardOptions:
    """Plain-data mirror of the settings :class:`KeyRingBuilder` itself exposes: the service name,
    algorithm, ephemeral key storage, ephemeral key rotation and retention, key files and ephemeral
    keys. It carries no behavior: the crypto provider factory and format provider a real ring needs
    still come from the caller - :meth:`apply_to` copies this data onto
    a builder the caller finishes and builds.

    Typically read from a configuration file with :meth:`from_mapping`, checked with
    :meth:`require_valid`, then applied::

        options = HkdfGuardOptions.from_mapping(config["HkdfGuard"]).require_valid()
        ring = (options.apply_to(KeyRingBuilder())
                .with_crypto_provider_factory(ManagedCryptoProviderFactory())
                .build())
    """

    MAX_EPHEMERAL_KEY_ROTATION_HOURS: ClassVar[int] = 1193
    """The largest :attr:`ephemeral_key_rotation_hours`: the longest rotation interval
    :class:`KeyRingBuilder` accepts, in whole hours."""

    MAX_EPHEMERAL_KEY_RETENTION_HOURS: ClassVar[int] = 87_600
    """The largest :attr:`ephemeral_key_retention_hours`: ten years, far beyond any process's
    lifetime. A larger value would be a typo."""

    service_name: str | None = None
    """The service name identifying this ring's KEK to the native library. Required with any key
    file, and with native ephemeral keys."""

    algorithm: AeadAlgorithm | None = None
    """The ring's default algorithm (``"Aes256Gcm"`` or ``"ChaCha20Poly1305"`` in configuration),
    used by every key without one of its own. ``None`` keeps the builder's default, AES-256-GCM."""

    ephemeral_key_storage: EphemeralKeyStorage | None = None
    """Where ephemeral keys live (``"Managed"`` or ``"Native"`` in configuration). ``None`` keeps the
    builder's default, managed. Native needs :attr:`service_name` and a KEK for it on the host."""

    ephemeral_key_rotation_hours: int | None = None
    """Hours between scheduled ephemeral key rotations, 1 to :attr:`MAX_EPHEMERAL_KEY_ROTATION_HOURS`.
    ``None`` keeps the builder's 24-hour default. Applies only with ephemeral keys; can't be
    combined with :attr:`disable_ephemeral_key_rotation`."""

    disable_ephemeral_key_rotation: bool = False
    """True turns scheduled rotation off: the startup ephemeral key stays current until restart. Required
    for a key file above every ephemeral key, which the first rotation would otherwise replace as current."""

    ephemeral_key_retention_hours: int | None = None
    """Hours a superseded ephemeral key stays registered for decryption after a rotation replaces
    it, 1 to :attr:`MAX_EPHEMERAL_KEY_RETENTION_HOURS`. ``None`` keeps the builder's 24-hour default."""

    key_files: list[KeyFileOptions] = field(default_factory=list)
    """Versions whose DEK the native library opens from a key file."""

    ephemeral_keys: list[int] = field(default_factory=list)
    """Versions whose key is generated fresh at build (see :attr:`ephemeral_key_storage`) and never
    persisted."""

    @classmethod
    def from_mapping(cls, settings: Mapping[str, object]) -> Self:
        """Reads options from a parsed configuration section - a dict from JSON, TOML or YAML.

        Keys match a field ignoring case and underscores, so a .NET ``appsettings.json`` section
        (``"ServiceName"``, ``"KeyFiles": [{"Version": 1, "Path": "..."}]``) and snake_case
        (``"service_name"``) both read. Integers and booleans may also be given as strings, as an
        INI file or environment variable supplies them. An algorithm or storage is its name, matched
        ignoring case and underscores (``"Aes256Gcm"``, ``"AES_256_GCM"``, ``"Native"``), or its number. A ``None`` value leaves its field unset. The
        result is not validated: call :meth:`require_valid` or :meth:`validate`.

        :raises TypeError: ``settings`` or a key file entry is not a mapping
        :raises ValueError: an unknown key (a likely typo, never silently ignored), a key given
            twice, or a value of the wrong type
        """
        reader = _Reader(settings, "settings", _FIELDS)
        return cls(
            service_name=reader.read("service_name", _string),
            algorithm=reader.read("algorithm", _algorithm),
            ephemeral_key_storage=reader.read("ephemeral_key_storage", _storage),
            ephemeral_key_rotation_hours=reader.read("ephemeral_key_rotation_hours", _integer),
            disable_ephemeral_key_rotation=reader.read("disable_ephemeral_key_rotation", _boolean) or False,
            ephemeral_key_retention_hours=reader.read("ephemeral_key_retention_hours", _integer),
            key_files=reader.read("key_files", _list_of(_key_file)) or [],
            ephemeral_keys=reader.read("ephemeral_keys", _list_of(_integer)) or [],
        )

    def validate(self) -> list[str]:
        """Checks these options against the constraints :class:`KeyRingBuilder` enforces, plus what
        :meth:`apply_to` and build need: a valid service name, a service name with any key file or
        native ephemeral key, known algorithms and storage, every key file having a path,
        versions that don't collide across key files and ephemeral keys, and no key file above every
        ephemeral key while rotation is on - caught here, at configuration time, with a much clearer
        message than a failure deep inside build.

        :returns: every failure, or an empty list if these options are valid
        """
        failures: list[str] = []

        service_name_problem = ServiceNames.get_problem(self.service_name)
        if service_name_problem is not None:
            failures.append(f"service_name is invalid: {service_name_problem}")

        if self.ephemeral_key_rotation_hours is not None and not 1 <= self.ephemeral_key_rotation_hours <= self.MAX_EPHEMERAL_KEY_ROTATION_HOURS:
            failures.append(f"ephemeral_key_rotation_hours must be between 1 and {self.MAX_EPHEMERAL_KEY_ROTATION_HOURS}.")

        if self.ephemeral_key_retention_hours is not None and not 1 <= self.ephemeral_key_retention_hours <= self.MAX_EPHEMERAL_KEY_RETENTION_HOURS:
            failures.append(f"ephemeral_key_retention_hours must be between 1 and {self.MAX_EPHEMERAL_KEY_RETENTION_HOURS}.")

        if self.disable_ephemeral_key_rotation and self.ephemeral_key_rotation_hours is not None:
            failures.append("disable_ephemeral_key_rotation and ephemeral_key_rotation_hours can't both be set: "
                            "one turns rotation off, the other schedules it.")

        if not self.key_files and not self.ephemeral_keys:
            failures.append("At least one key file or ephemeral key is required.")

        if self.key_files and self.service_name is None:
            failures.append("service_name is required with key files: it names the KEK they are wrapped under.")

        if self.algorithm is not None and not _is_member(self.algorithm, AeadAlgorithm):
            failures.append(f"algorithm must be {_ALGORITHM_CHOICES}.")

        if self.ephemeral_key_storage is not None and not _is_member(self.ephemeral_key_storage, EphemeralKeyStorage):
            failures.append(f"ephemeral_key_storage must be {_STORAGE_CHOICES}.")

        if self.ephemeral_key_storage == EphemeralKeyStorage.NATIVE and self.ephemeral_keys and self.service_name is None:
            failures.append("service_name is required with native ephemeral keys: it names the KEK they are wrapped under.")

        failures.extend(self._key_failures())
        return failures

    def _key_failures(self) -> list[str]:
        """Every key file's and version's problems: a missing or relative path, an unknown algorithm, a
        version out of range or registered twice, and a key file above every ephemeral key while
        rotation is on."""
        failures: list[str] = []
        for key_file in self.key_files:
            path = os.fspath(key_file.path)
            if not path.strip():
                failures.append(f"key_files version {key_file.version} is missing a path.")
            elif not _is_fully_qualified(path):
                failures.append(f"key_files version {key_file.version} has the path {path!r}, which isn't fully qualified: the file opened "
                                "would depend on the working directory. Give the full path.")
            if key_file.algorithm is not None and not _is_member(key_file.algorithm, AeadAlgorithm):
                failures.append(f"key_files version {key_file.version} has an unknown algorithm; it must be {_ALGORITHM_CHOICES}.")

        all_versions = [key_file.version for key_file in self.key_files] + list(self.ephemeral_keys)
        failures.extend(f"Version {version} is outside the signed 32-bit range {KeyVersions.MIN_VALUE} to {KeyVersions.MAX_VALUE}."
                        for version in sorted(set(all_versions)) if not KeyVersions.is_valid(version))

        versions = Counter([key_file.version for key_file in self.key_files] + list(self.ephemeral_keys))
        failures.extend(f"Version {version} is registered more than once across key_files/ephemeral_keys."
                        for version, count in versions.items() if count > 1)

        if self.key_files and self.ephemeral_keys and not self.disable_ephemeral_key_rotation:
            highest_key_file = max(key_file.version for key_file in self.key_files)
            if highest_key_file > max(self.ephemeral_keys):
                failures.append(f"key_files version {highest_key_file} is above every ephemeral key version, so the first scheduled rotation "
                                "would supersede it as the current version and new values would be encrypted under a key that does not "
                                "survive a restart. Register the ephemeral key at a version above every key file, or set "
                                "disable_ephemeral_key_rotation.")

        return failures

    def require_valid(self) -> Self:
        """:returns: these same options, for chaining into :meth:`apply_to`
        :raises OptionsValidationError: any rule is broken; it lists every failure
        """
        failures = self.validate()
        if failures:
            raise OptionsValidationError(failures)
        return self

    def apply_to(self, builder: KeyRingBuilder) -> KeyRingBuilder:
        """Copies every set option onto ``builder``; unset ones leave the builder's defaults in place.
        The caller still supplies the crypto provider factory and (optionally) format
        provider, and calls build - those are behavior, not something options carry as data. Doesn't
        validate: call :meth:`require_valid` first for one clear report of every problem.

        :returns: ``builder``, for chaining
        :raises ValueError: an option the builder itself rejects
        """
        if self.service_name is not None:
            builder.with_service_name(self.service_name)

        if self.algorithm is not None:
            builder.with_algorithm(self.algorithm)

        if self.ephemeral_key_storage is not None:
            builder.with_ephemeral_key_storage(self.ephemeral_key_storage)

        if self.ephemeral_key_rotation_hours is not None:
            builder.with_ephemeral_key_rotation(timedelta(hours=self.ephemeral_key_rotation_hours))

        if self.disable_ephemeral_key_rotation:
            builder.without_ephemeral_key_rotation()

        if self.ephemeral_key_retention_hours is not None:
            builder.with_ephemeral_key_retention(timedelta(hours=self.ephemeral_key_retention_hours))

        for key_file in self.key_files:
            builder.with_key_file(key_file.version, key_file.path, key_file.algorithm)

        for version in self.ephemeral_keys:
            builder.with_ephemeral_key(version)

        return builder


# --- Reading configuration -------------------------------------------------------------------

_FIELDS: tuple[str, ...] = (
    "service_name", "algorithm", "ephemeral_key_storage", "ephemeral_key_rotation_hours",
    "disable_ephemeral_key_rotation", "ephemeral_key_retention_hours", "key_files", "ephemeral_keys",
)
_KEY_FILE_FIELDS: tuple[str, ...] = ("version", "path", "algorithm")
_ALGORITHM_CHOICES: str = "Aes256Gcm or ChaCha20Poly1305"
_STORAGE_CHOICES: str = "Managed or Native"


def _is_member(value: object, enum: type[IntEnum]) -> bool:
    return not isinstance(value, bool) and value in set(enum)


def _normalize(key: str) -> str:
    return key.replace("_", "").casefold()


class _Reader:
    """A configuration section's values by field name, matched ignoring case and underscores."""

    def __init__(self, settings: object, where: str, fields: tuple[str, ...]) -> None:
        if not isinstance(settings, Mapping):
            raise TypeError(f"{where} must be a mapping; it is {type(settings).__name__}.")
        known = {_normalize(name): name for name in fields}
        self._values: dict[str, object] = {}
        self._where = where
        for key, value in settings.items():
            if not isinstance(key, str):
                raise ValueError(f"{where} has a key that is not a string: {key!r}.")
            name = known.get(_normalize(key))
            if name is None:
                raise ValueError(f"{where} has an unknown key '{key}'. Known keys: {', '.join(fields)}.")
            if name in self._values:
                raise ValueError(f"{where} gives '{name}' more than once.")
            self._values[name] = value

    def read[T](self, name: str, convert: Callable[[object, str], T]) -> T | None:
        value = self._values.get(name)
        return None if value is None else convert(value, f"{self._where}.{name}")


def _string(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{where} must be a string; it is {type(value).__name__}.")
    return value


def _integer(value: object, where: str) -> int:
    # bool is an int subclass, but true is never a sensible version or interval.
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and _INTEGER.fullmatch(value.strip()):
        return int(value.strip())
    raise ValueError(f"{where} must be an integer; it is {value!r}.")


def _boolean(value: object, where: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().casefold() in ("true", "false"):
        return value.strip().casefold() == "true"
    raise ValueError(f"{where} must be true or false; it is {value!r}.")


def _enum_member[E: IntEnum](enum: type[E], choices: str) -> Callable[[object, str], E]:
    """Reads a member by its name, matched ignoring case and underscores, or by its number."""
    names = {_normalize(member.name): member for member in enum}

    def read(value: object, where: str) -> E:
        if isinstance(value, enum):
            return value
        if isinstance(value, str):
            member = names.get(_normalize(value.strip()))
            if member is not None:
                return member
            if _INTEGER.fullmatch(value.strip()):
                value = int(value.strip())
        if isinstance(value, int) and not isinstance(value, bool) and value in set(enum):
            return enum(value)
        raise ValueError(f"{where} must be {choices}; it is {value!r}.")

    return read


_algorithm = _enum_member(AeadAlgorithm, _ALGORITHM_CHOICES)
_storage = _enum_member(EphemeralKeyStorage, _STORAGE_CHOICES)


def _path(value: object, where: str) -> str | os.PathLike[str]:
    if isinstance(value, str | os.PathLike):
        return value
    raise ValueError(f"{where} must be a path; it is {type(value).__name__}.")


def _key_file(value: object, where: str) -> KeyFileOptions:
    if isinstance(value, KeyFileOptions):
        return value
    reader = _Reader(value, where, _KEY_FILE_FIELDS)
    version = reader.read("version", _integer)
    if version is None:
        raise ValueError(f"{where} is missing its version.")
    return KeyFileOptions(version, reader.read("path", _path) or "", reader.read("algorithm", _algorithm))


def _list_of[T](convert: Callable[[object, str], T]) -> Callable[[object, str], list[T]]:
    def read_list(value: object, where: str) -> list[T]:
        if isinstance(value, str | bytes) or not isinstance(value, Sequence):
            raise ValueError(f"{where} must be a list; it is {type(value).__name__}.")
        return [convert(item, f"{where}[{index}]") for index, item in enumerate(value)]

    return read_list


def _is_fully_qualified(path: str, platform: str = sys.platform) -> bool:
    """Whether ``path`` names one location whatever the current directory and drive, judged on the
    string alone, as the native factory judges a key file path: on Windows a drive letter and root,
    or a UNC or device path; elsewhere a leading '/'."""
    if platform != "win32":
        return path.startswith("/")
    if path.startswith(("\\\\", "//")):
        return len(path) > 2
    drive, rest = ntpath.splitdrive(path)
    return len(drive) == 2 and drive[1] == ":" and rest.startswith(("\\", "/"))
