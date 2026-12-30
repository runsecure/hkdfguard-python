"""The environment an OpenSSL provider would load code from, checked before one is loaded.

A provider is loaded into this process, beside everything ``ssl`` and the HkdfGuard libraries hold,
and the environment chooses what it loads: OpenSSL's module, engine and configuration locations,
pkcs11-provider's PKCS#11 module, tpm2-openssl's TCTI module (tpm2-tss dlopens a TCTI name holding a
``/`` as a path), and the dynamic linker's search and preload lists. Any of them could run a module
someone else wrote, as ``LD_PRELOAD`` could - which the native library's loaders refuse. So each
location named must be where only root could have put it: checked from ``/``, as
:meth:`TrustedFile.require_root_controlled <hkdfguard.securefile.TrustedFile.require_root_controlled>`
checks it. A location that doesn't exist yet passes when only root could create it.

**What this can't do.** ``ssl`` loads OpenSSL, and OpenSSL reads its configuration, before any code
here can run: a hostile ``OPENSSL_CONF`` or ``LD_PRELOAD`` present when the process started has already
run what it names. Refusing then stops a key being used in such a process; it doesn't undo it.
Nothing here is checked for a certificate that uses no provider. The environment a service starts with
is for its service manager to control. Three are checked: the one the process started with, the one it had when this module was
imported - a value set and removed again before a provider is asked for was still there to be read -
and the current one.

The policy takes the variables' values and the check as arguments, so it is tested on every platform."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from hkdfguard.securefile import TrustedFile

DIRECTORY_VARIABLES: Final = ("OPENSSL_MODULES", "OPENSSL_ENGINES", "OPENSSL_CONF_INCLUDE")
"""Directories OpenSSL loads provider or engine modules, or included configuration files, from."""

FILE_VARIABLES: Final = ("OPENSSL_CONF",)
"""OpenSSL's configuration file, which can name and activate any provider module by path."""

MODULE_VARIABLES: Final = ("PKCS11_PROVIDER_MODULE",)
"""A module dlopened by name: a bare name is found by the dynamic linker's search, a path as it is."""

TCTI_VARIABLE: Final = "TPM2OPENSSL_TCTI"
"""tpm2-openssl's TCTI, ``name[:configuration]``; tpm2-tss dlopens a name holding a ``/`` as a path."""

LIBRARY_PATH_VARIABLE: Final = "LD_LIBRARY_PATH"
PRELOAD_VARIABLE: Final = "LD_PRELOAD"
AUDIT_VARIABLE: Final = "LD_AUDIT"

VARIABLES: Final = (*DIRECTORY_VARIABLES, *FILE_VARIABLES, *MODULE_VARIABLES, TCTI_VARIABLE, LIBRARY_PATH_VARIABLE, PRELOAD_VARIABLE,
                    AUDIT_VARIABLE)

type Resolve = Callable[[str, bool, str], bool]
"""Checks a location (path, whether it must be a directory, what it is) is root's alone: returns
whether it exists, raises ``PermissionError`` if it isn't trusted."""


def read_environment(current: Callable[[str], str | None], initial_environment: bytes | None) -> dict[str, list[str]]:
    """Every value each variable has had: in the environment the process started with
    (``initial_environment``, /proc/self/environ's NUL-separated block) - which OpenSSL and the
    dynamic linker may have read before Python could change it - and in the current one, which a
    later ``getenv`` reads. Only these variables' values are decoded, strictly.

    :raises PermissionError: a value isn't UTF-8, so the paths in it can't be checked
    """
    values: dict[str, list[str]] = {name: [] for name in VARIABLES}
    names = {name.encode("ascii"): name for name in VARIABLES}
    if initial_environment is not None:
        for entry in initial_environment.split(b"\0"):
            key, equals, raw = entry.partition(b"=")
            if equals and key in names:
                try:
                    values[names[key]].append(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    raise _not_utf8(names[key]) from None
    for name, found in values.items():
        value = current(name)
        if value is None:
            continue
        try:
            value.encode("utf-8")  # os.environ holds bytes that aren't UTF-8 as lone surrogates
        except UnicodeEncodeError:
            raise _not_utf8(name) from None
        if value not in found:
            found.append(value)
    return values


def verify(environment: Mapping[str, Sequence[str]], resolve: Resolve) -> None:
    """Requires every location the variables name to be root's alone.

    :param environment: every value of each variable (see :func:`read_environment`)
    :param resolve: the location check (see :data:`Resolve`)
    :raises PermissionError: a variable names a location that isn't trusted, or one that can't be
        checked: relative, empty, or using a dynamic-linker substitution (``$ORIGIN``)
    """
    _verify_openssl(environment, resolve)
    _verify_dynamic_linker(environment, resolve)


def _verify_openssl(environment: Mapping[str, Sequence[str]], resolve: Resolve) -> None:
    for variable in (*DIRECTORY_VARIABLES, *FILE_VARIABLES):
        for value in environment.get(variable, ()):
            if not value:
                raise _refused(variable, value, "nothing: an empty location, which OpenSSL may read as the working directory")
            _verify_location(variable, value, value, directory=variable in DIRECTORY_VARIABLES, resolve=resolve)

    # A bare module name is found by the dynamic linker's search, which the LD_LIBRARY_PATH check below covers.
    for variable in MODULE_VARIABLES:
        for value in environment.get(variable, ()):
            if "/" in value or "$" in value:
                _verify_location(variable, value, value, directory=False, resolve=resolve)
    for value in environment.get(TCTI_VARIABLE, ()):
        module = value.partition(":")[0]
        if "/" in module or "$" in module:
            _verify_location(TCTI_VARIABLE, value, module, directory=False, resolve=resolve)


def _verify_dynamic_linker(environment: Mapping[str, Sequence[str]], resolve: Resolve) -> None:
    # As the native library's Linux loader checks them. An empty LD_LIBRARY_PATH is ignored; an
    # empty entry in one is the working directory.
    for value in environment.get(LIBRARY_PATH_VARIABLE, ()):
        if not value:
            continue
        for entry in re.split("[:;]", value):
            if not entry:
                raise _refused(LIBRARY_PATH_VARIABLE, value, "an empty entry, which means the working directory")
            _verify_location(LIBRARY_PATH_VARIABLE, value, entry, directory=True, resolve=resolve)
    for variable, separators in ((PRELOAD_VARIABLE, "[ :]"), (AUDIT_VARIABLE, "[:]")):
        for value in environment.get(variable, ()):
            for entry in filter(None, re.split(separators, value)):
                if "/" in entry or "$" in entry:
                    _verify_location(variable, value, entry, directory=False, resolve=resolve)


def _verify_location(variable: str, value: str, entry: str, *, directory: bool, resolve: Resolve) -> None:
    # Refused before the check, whose message would quote the path as it is: a line break in it could forge a log line.
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in entry):
        raise _refused(variable, value, "a control character, which no location this checks needs")
    if "$" in entry:
        raise _refused(variable, value, f"{entry!r}, which uses a substitution ($ORIGIN, $LIB or $PLATFORM) that can't be checked in advance")
    if not entry.startswith("/"):
        raise _refused(variable, value, f"{entry!r}, which is relative to the working directory")
    try:
        resolve(entry, directory, variable)
    except OSError as error:  # PermissionError (untrusted) is an OSError too
        raise PermissionError(f"{variable} ({value!r}) names {entry!r}, which an OpenSSL provider could load code from: {error} Unset "
                              f"{variable}, or make it name a location only root can modify.") from error


def _refused(variable: str, value: str, what: str) -> PermissionError:
    return PermissionError(f"{variable} ({value!r}) names {what}; an OpenSSL provider could load code from there. Refusing to load one. "
                           f"Unset {variable}, or make it name a location only root can modify.")


def _not_utf8(name: str) -> PermissionError:
    return PermissionError(f"{name} holds bytes that aren't UTF-8, so the locations it names can't be checked; refusing to load an OpenSSL "
                           "provider. Unset it, or give it UTF-8 paths.")


def _resolve(path: str, directory: bool, what: str) -> bool:
    return TrustedFile.require_root_controlled(path, directory=directory, what=what)


def _read_proc_environ() -> bytes | None:
    try:
        with open("/proc/self/environ", "rb") as environ:
            return environ.read()
    except OSError:
        return None


# Read at import too: a process that makes itself non-dumpable later can no longer open it.
_IMPORT_TIME_ENVIRONMENT: Final = _read_proc_environ() if sys.platform.startswith("linux") else None

# What Python had set by then: os.environ's changes reach getenv, but not /proc/self/environ.
_IMPORT_TIME_VALUES: Final = {name: value for name in VARIABLES if (value := os.environ.get(name)) is not None}


def verify_process_environment() -> None:
    """Checks this process's environment, as it started, as it was at import and as it is now.

    :raises PermissionError: a location isn't root's alone, or (on Linux) the environment the
        process started with can't be read
    """
    initial = None
    if sys.platform.startswith("linux"):
        initial = _read_proc_environ() or _IMPORT_TIME_ENVIRONMENT
        if initial is None:
            raise PermissionError("/proc/self/environ can't be read - the process is not dumpable, or /proc isn't mounted - so the "
                                  "environment OpenSSL and the dynamic linker read at startup can't be checked; refusing to load an "
                                  "OpenSSL provider. Load the certificate before making the process non-dumpable.")
    values = read_environment(os.environ.get, initial)
    for name, found in read_environment(_IMPORT_TIME_VALUES.get, None).items():
        values[name] += (value for value in found if value not in values[name])
    verify(values, _resolve)
