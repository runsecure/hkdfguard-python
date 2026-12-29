"""The environment an OpenSSL provider would load code from, checked before one is loaded."""

from __future__ import annotations

import os
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.options.certificate import _openssl_provider, _provider_environment
from hkdfguard.options.certificate._provider_environment import read_environment, verify


class Locations:
    """A fake location check: ``trusted`` are root's alone, anything else is refused."""

    def __init__(self, *trusted: str) -> None:
        self.trusted = set(trusted)
        self.checked: list[tuple[str, bool, str]] = []

    def __call__(self, path: str, directory: bool, what: str) -> bool:
        self.checked.append((path, directory, what))
        if path not in self.trusted:
            raise PermissionError(f"{what} '{path}' is not trusted: it is the test's.")
        return True


def check(locations: Locations, **variables: str) -> None:
    verify({name: [value] for name, value in variables.items()}, locations)


def test_an_environment_naming_none_of_them_passes_without_a_check() -> None:
    locations = Locations()
    verify(read_environment(lambda name: None, None), locations)
    assert locations.checked == []


@pytest.mark.parametrize(("variable", "directory"), [("OPENSSL_MODULES", True), ("OPENSSL_ENGINES", True), ("OPENSSL_CONF_INCLUDE", True),
                                                     ("OPENSSL_CONF", False)])
def test_openssls_own_locations_must_be_roots(variable: str, directory: bool) -> None:
    locations = Locations("/usr/lib/ossl")
    check(locations, **{variable: "/usr/lib/ossl"})
    assert locations.checked == [("/usr/lib/ossl", directory, variable)]

    with pytest.raises(PermissionError, match=rf"^{variable} \('/home/u/ossl'\) names '/home/u/ossl', which an OpenSSL provider could load"):
        check(locations, **{variable: "/home/u/ossl"})
    with pytest.raises(PermissionError, match="relative to the working directory"):
        check(locations, **{variable: "ossl"})
    with pytest.raises(PermissionError, match="an empty location"):
        check(locations, **{variable: ""})


def test_a_pkcs11_module_named_by_path_must_be_roots_and_a_bare_name_is_left_to_the_linkers_search() -> None:
    locations = Locations("/usr/lib/pkcs11/softhsm2.so")
    check(locations, PKCS11_PROVIDER_MODULE="softhsm2.so")
    assert locations.checked == []
    check(locations, PKCS11_PROVIDER_MODULE="/usr/lib/pkcs11/softhsm2.so")
    assert locations.checked == [("/usr/lib/pkcs11/softhsm2.so", False, "PKCS11_PROVIDER_MODULE")]

    with pytest.raises(PermissionError, match=r"names '/tmp/evil\.so'"):
        check(locations, PKCS11_PROVIDER_MODULE="/tmp/evil.so")
    with pytest.raises(PermissionError, match="relative to the working directory"):
        check(locations, PKCS11_PROVIDER_MODULE="./evil.so")
    with pytest.raises(PermissionError, match="substitution"):
        check(locations, PKCS11_PROVIDER_MODULE="$ORIGIN/evil.so")


@pytest.mark.parametrize("tcti", ["device:/dev/tpmrm0", "device", "tabrmd:bus_type=system", "mssim:host=localhost,port=2321",
                                  "libtss2-tcti-device.so.0:/dev/tpmrm0", ""])
def test_a_tcti_naming_its_module_by_name_is_left_to_the_linkers_search(tcti: str) -> None:
    locations = Locations()
    check(locations, TPM2OPENSSL_TCTI=tcti)
    assert locations.checked == []


def test_a_tcti_naming_its_module_by_path_must_name_roots_module() -> None:
    module = "/usr/lib/x86_64-linux-gnu/libtss2-tcti-device.so.0"
    locations = Locations(module)
    check(locations, TPM2OPENSSL_TCTI=f"{module}:/dev/tpmrm0")
    assert locations.checked == [(module, False, "TPM2OPENSSL_TCTI")]

    # tpm2-tss dlopens a name holding a '/' as a path: this would run /tmp/evil.so in this process.
    with pytest.raises(PermissionError, match=r"^TPM2OPENSSL_TCTI \('/tmp/evil.so:x'\) names '/tmp/evil.so'"):
        check(locations, TPM2OPENSSL_TCTI="/tmp/evil.so:x")
    with pytest.raises(PermissionError, match="relative to the working directory"):
        check(locations, TPM2OPENSSL_TCTI="lib/evil.so")


def test_the_dynamic_linkers_lists_are_checked_as_the_native_loader_checks_them() -> None:
    locations = Locations("/usr/lib", "/usr/lib/libpreload.so")
    check(locations, LD_LIBRARY_PATH="", LD_PRELOAD="libbare.so", LD_AUDIT="")
    assert locations.checked == []
    check(locations, LD_LIBRARY_PATH="/usr/lib", LD_PRELOAD="libbare.so /usr/lib/libpreload.so")
    assert locations.checked == [("/usr/lib", True, "LD_LIBRARY_PATH"), ("/usr/lib/libpreload.so", False, "LD_PRELOAD")]

    with pytest.raises(PermissionError, match="an empty entry, which means the working directory"):
        check(locations, LD_LIBRARY_PATH="/usr/lib:")
    with pytest.raises(PermissionError, match="names '/home/u/lib'"):
        check(locations, LD_LIBRARY_PATH="/usr/lib;/home/u/lib")
    with pytest.raises(PermissionError, match=r"names '/tmp/audit\.so'"):
        check(locations, LD_AUDIT="/tmp/audit.so")


def test_both_the_starting_and_the_current_environment_are_checked() -> None:
    initial = b"PATH=/usr/bin\0OPENSSL_MODULES=/home/u/started\0HOME=/home/u\0"
    environment = read_environment({"OPENSSL_MODULES": "/usr/lib/ossl"}.get, initial)
    assert environment["OPENSSL_MODULES"] == ["/home/u/started", "/usr/lib/ossl"]

    # The value OpenSSL may have read at startup is refused, though Python has changed it since.
    with pytest.raises(PermissionError, match="names '/home/u/started'"):
        verify(environment, Locations("/usr/lib/ossl"))


def test_a_value_that_isnt_utf8_is_refused() -> None:
    with pytest.raises(PermissionError, match="OPENSSL_CONF holds bytes that aren't UTF-8"):
        read_environment(lambda name: None, b"OPENSSL_CONF=/etc/\xff\0")
    with pytest.raises(PermissionError, match="LD_PRELOAD holds bytes that aren't UTF-8"):
        read_environment({"LD_PRELOAD": "/x/\udcff.so"}.get, None)


def test_a_value_with_a_line_break_is_quoted_not_written_raw() -> None:
    locations = Locations()
    with pytest.raises(PermissionError, match="a control character") as raised:
        check(locations, OPENSSL_MODULES="/x\nforged log line")
    assert "\n" not in str(raised.value)
    assert locations.checked == []


def test_the_environment_is_checked_before_a_provider_is_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse() -> None:
        raise PermissionError("refused")

    def no_library() -> Any:
        raise AssertionError("the library was reached")

    monkeypatch.setattr(_provider_environment, "verify_process_environment", refuse)
    monkeypatch.setattr(_openssl_provider, "_libcrypto", no_library)
    monkeypatch.setattr(_openssl_provider, "_loaded", {})
    if ssl.OPENSSL_VERSION_INFO[0] < 3:
        pytest.skip("OpenSSL 3 only")
    with pytest.raises(PermissionError, match="refused"):
        _openssl_provider.ensure_loaded("tpm2")


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Linux and macOS paths")
def test_the_process_environment_is_checked_against_real_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in _provider_environment.VARIABLES:
        monkeypatch.delenv(name, raising=False)
    if sys.platform.startswith("linux") and any(_provider_environment.read_environment(lambda name: None,
                                                                                       _provider_environment._read_proc_environ()).values()):
        pytest.skip("This process started with one of the variables set.")
    _provider_environment.verify_process_environment()

    monkeypatch.setenv("OPENSSL_MODULES", "/usr/lib")
    _provider_environment.verify_process_environment()

    if os.geteuid() != 0:  # type: ignore[attr-defined,unused-ignore]
        monkeypatch.setenv("TPM2OPENSSL_TCTI", f"{tmp_path}/libtss2-tcti-evil.so")
        with pytest.raises(PermissionError, match=r"^TPM2OPENSSL_TCTI .* is not trusted"):
            _provider_environment.verify_process_environment()


def test_the_environment_is_checked_again_for_a_provider_already_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    if ssl.OPENSSL_VERSION_INFO[0] < 3:
        pytest.skip("OpenSSL 3 only")
    monkeypatch.setattr(_openssl_provider, "_loaded", {"pkcs11": 1})
    checks: list[None] = []
    monkeypatch.setattr(_provider_environment, "verify_process_environment", lambda: checks.append(None))
    _openssl_provider.ensure_loaded("pkcs11")
    assert checks == [None]


def test_a_value_set_at_import_and_removed_since_is_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _provider_environment.VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(_provider_environment, "_read_proc_environ", lambda: b"PATH=/bin\0")
    monkeypatch.setattr(_provider_environment, "_IMPORT_TIME_VALUES", {"OPENSSL_CONF": "openssl.cnf"})
    with pytest.raises(PermissionError, match=r"OPENSSL_CONF .* relative to the working directory"):
        _provider_environment.verify_process_environment()


IMPORT_TIME_SCRIPT = """
import os
os.environ["OPENSSL_CONF"] = "relative.cnf"
from hkdfguard.options.certificate import _provider_environment
del os.environ["OPENSSL_CONF"]
try:
    _provider_environment.verify_process_environment()
except PermissionError as error:
    print(error)
"""


@pytest.mark.skipif(sys.platform not in ("linux", "darwin"), reason="Linux and macOS paths")
def test_what_is_set_when_the_module_is_imported_is_remembered() -> None:
    # In a process of its own, so that the import is its first, started with none of the variables set.
    environment = {name: value for name, value in os.environ.items() if name not in _provider_environment.VARIABLES}
    completed = subprocess.run([sys.executable, "-c", IMPORT_TIME_SCRIPT], capture_output=True, text=True, timeout=60, check=True, env=environment)
    assert "OPENSSL_CONF ('relative.cnf')" in completed.stdout and "relative to the working directory" in completed.stdout
