"""NativeSecretSource over the fake native table (native-integration-v1 §10.1, §11's secret column)."""

from __future__ import annotations

import asyncio
import sys

import pytest
from hkdfguard.abstractions import AuthenticationTagMismatchError, CryptographicError, InvalidKeyFileError, PlatformNotSupportedError
from hkdfguard.native import NativeSecretSource
from hkdfguard.native._secret_source import _no_secrets_message
from hkdfguard.native.interop import NativeCapabilities, NativeStatus
from native_fake_test_support import SERVICE, CallKind, FakeNativeAead, NativeCall

NAME = "tls-pfx-password"
FILE_PATH = "/etc/hkdfguard/keys/com.hkdfguard.native.test/tls-pfx-password.secret"


def create(secret: bytes = "pässwörd".encode(), native: FakeNativeAead | None = None) -> tuple[NativeSecretSource, FakeNativeAead]:
    native = native if native is not None else FakeNativeAead()
    native.protect(FILE_PATH, SERVICE, NAME, secret)
    return NativeSecretSource._with_native(native, SERVICE, {NAME: FILE_PATH}), native


def read(source: NativeSecretSource, name: str = NAME) -> bytes:
    result = bytearray(source.find_max_decrypted_length(name) or 0)
    return bytes(result[: source.decrypt(name, result)])


@pytest.mark.parametrize("secret", ["correct horse battery staple", "pässwörd - 你好", "x", "p" * 256])
def test_a_secret_reads_back_as_its_bytes(secret: str) -> None:
    source, _ = create(secret.encode())
    assert read(source) == secret.encode()


def test_a_secret_is_written_undecoded_even_when_it_isnt_utf8() -> None:
    source, _ = create(b"\xff\xfe\x00binary")
    assert read(source) == b"\xff\xfe\x00binary"


def test_names_are_compared_ignoring_ascii_case_and_unwrapped_under_the_exact_protected_name() -> None:
    source, native = create(b"secret")
    assert read(source, "TLS-PFX-Password") == b"secret"
    unwraps = [c for c in native.calls if c.kind is CallKind.UNWRAP_SECRET]
    assert [c.secret_name for c in unwraps] == [NAME]
    assert [c.service for c in unwraps] == [SERVICE]


def test_only_ascii_case_is_folded() -> None:
    # The Kelvin sign lower-cases to an ASCII 'k' under str.lower(); a name holding it is another name.
    native = FakeNativeAead()
    native.protect(FILE_PATH, SERVICE, "key", b"secret")
    source = NativeSecretSource._with_native(native, SERVICE, {"key": FILE_PATH})
    assert source.find_max_decrypted_length("\u212aey") is None
    assert source.decrypt("\u212aey", bytearray(256)) == 0
    assert source.find_max_decrypted_length("KEY") == 256


def test_an_unknown_name_is_missing_without_reaching_the_library() -> None:
    source, native = create()
    assert source.find_max_decrypted_length("missing") is None
    result = bytearray(b"\xaa" * 8)
    assert source.decrypt("missing", result) == 0
    assert result == b"\xaa" * 8
    assert native.calls == []
    with pytest.raises(TypeError):
        source.decrypt(None, result)  # type: ignore[arg-type]


def test_the_maximum_is_the_longest_secret_without_reading_the_file() -> None:
    source, native = create(b"short")
    assert source.find_max_decrypted_length(NAME) == 256
    assert native.calls == []


def test_nothing_is_cached_a_secret_protected_again_is_read_at_the_next_lookup() -> None:
    source, native = create(b"first")
    assert read(source) == b"first"
    native.protect(FILE_PATH, SERVICE, NAME, b"second")
    assert read(source) == b"second"
    assert native.call_count(CallKind.OPEN_SECRET_FILE) == 2


def test_the_secret_and_wrapped_buffers_are_zeroed_on_every_path() -> None:
    source, native = create(b"a password")
    released: list[bytearray] = []
    source._secret_buffer_released = released.append

    read(source)
    with pytest.raises(ValueError, match="result holds 3"):
        source.decrypt(NAME, bytearray(3))
    native.intercept = lambda c: NativeStatus.PAYLOAD_AUTH_FAILED if c.kind is CallKind.UNWRAP_SECRET else None
    with pytest.raises(CryptographicError):
        source.decrypt(NAME, bytearray(256))

    assert len(released) == 3
    assert all(buffer == bytearray(256) for buffer in released)
    # The secret buffer is the one the library was handed - the secret is never copied elsewhere -
    # and so is each wrapped buffer.
    unwraps = [c for c in native.calls if c.kind is CallKind.UNWRAP_SECRET]
    assert [c.output for c in unwraps] == released
    assert all(c.output is buffer for c, buffer in zip(unwraps, released, strict=True))
    opens = [c for c in native.calls if c.kind is CallKind.OPEN_SECRET_FILE]
    assert all(isinstance(c.output, bytearray) and c.output == bytearray(510) for c in opens)


def test_a_too_small_result_is_zeroed() -> None:
    source, _ = create(b"a longer password")
    result = bytearray(b"\xaa" * 4)
    with pytest.raises(ValueError, match="17 bytes"):
        source.decrypt(NAME, result)
    assert result == bytearray(4)


WRAPPED = len(FILE_PATH.encode())  # what the fake's open reports


@pytest.mark.parametrize(("wrapped", "secret", "message"), [(511, 5, "payload of 511 bytes"), (0, 5, "payload of 0 bytes"),
                                                           (WRAPPED, 257, "secret of 257 bytes"), (WRAPPED, 0, "secret of 0 bytes")])
def test_a_length_outside_the_buffer_is_refused(wrapped: int, secret: int, message: str) -> None:
    source, native = create(b"hello")
    native.override_secret_lengths = (wrapped, secret)
    with pytest.raises(CryptographicError, match=message):
        source.decrypt(NAME, bytearray(512))


@pytest.mark.parametrize(("status", "expected"), [
    (NativeStatus.FILE_NOT_FOUND, FileNotFoundError),
    (NativeStatus.FILE_ACCESS_DENIED, PermissionError),
    (NativeStatus.FILE_UNTRUSTED, PermissionError),
    (NativeStatus.FILE_OUTSIDE_ROOTS, PermissionError),
    (NativeStatus.FILE_TOO_SHORT, InvalidKeyFileError),
    (NativeStatus.FILE_MALFORMED, InvalidKeyFileError),
    (NativeStatus.FILE_IO, OSError),
    (NativeStatus.KEK_NOT_FOUND, CryptographicError),
    (NativeStatus.KEK_ACCESS_DENIED, CryptographicError),
    (NativeStatus.NOT_SUPPORTED, PlatformNotSupportedError),
    (NativeStatus.INVALID_ARGUMENT, CryptographicError),
    (NativeStatus.INTERNAL_ERROR, CryptographicError),
], ids=lambda v: getattr(v, "name", getattr(v, "__name__", str(v))))
def test_opening_the_file_maps_each_status_unwrapped(status: NativeStatus, expected: type[Exception]) -> None:
    source, native = create()

    def fail_open(call: NativeCall) -> NativeStatus | None:
        return status if call.kind is CallKind.OPEN_SECRET_FILE else None

    native.intercept = fail_open

    with pytest.raises(Exception) as caught:
        source.decrypt(NAME, bytearray(256))

    assert type(caught.value) is expected
    assert caught.value.__cause__ is None
    assert f"Protected-secret file '{FILE_PATH}' (secret '{NAME}') of service '{SERVICE}'" in str(caught.value)
    assert native.call_count(CallKind.UNWRAP_SECRET) == 0


def test_a_missing_file_names_its_path() -> None:
    source, native = create()
    native.secret_files.clear()
    with pytest.raises(FileNotFoundError) as caught:
        source.decrypt(NAME, bytearray(256))
    assert caught.value.filename == FILE_PATH


def test_a_wrong_service_or_name_says_so() -> None:
    native = FakeNativeAead()
    native.protect(FILE_PATH, "other.service", NAME, b"x")
    source = NativeSecretSource._with_native(native, SERVICE, {NAME: FILE_PATH})

    with pytest.raises(CryptographicError, match="wrong service or secret name, or the file was altered") as caught:
        source.decrypt(NAME, bytearray(256))
    assert not isinstance(caught.value, AuthenticationTagMismatchError)


@pytest.mark.parametrize("name", ["", "Tls-Password", "tls password", "tls/password", "pässwort", "a" * 65, None, 7])
def test_a_secret_name_the_library_refuses_is_refused_at_construction(name: object) -> None:
    with pytest.raises(ValueError, match="isn't a secret name"):
        NativeSecretSource._with_native(FakeNativeAead(), SERVICE, {name: FILE_PATH})  # type: ignore[dict-item]
    assert not NativeSecretSource.is_valid_secret_name(name)


def test_secret_names_up_to_64_characters_are_accepted() -> None:
    assert NativeSecretSource.is_valid_secret_name("a" * 64)
    assert not NativeSecretSource.is_valid_secret_name("a" * 65)
    assert NativeSecretSource.is_valid_secret_name("vault.password_2-b")


@pytest.mark.parametrize("path", ["relative/path.secret", "", "/etc/x\0.secret", "C:\\keys\\x.secret"])
def test_a_path_that_is_not_fully_qualified_is_refused(path: str) -> None:
    with pytest.raises(ValueError, match="fully qualified path"):
        NativeSecretSource._with_native(FakeNativeAead(), SERVICE, {NAME: path})


def test_a_path_that_isnt_a_str_is_refused() -> None:
    with pytest.raises(TypeError):
        NativeSecretSource._with_native(FakeNativeAead(), SERVICE, {NAME: None})  # type: ignore[dict-item]


def test_a_bad_service_name_or_no_map_is_refused() -> None:
    with pytest.raises(ValueError):
        NativeSecretSource._with_native(FakeNativeAead(), "bad service", {NAME: FILE_PATH})
    with pytest.raises(TypeError):
        NativeSecretSource._with_native(FakeNativeAead(), SERVICE, None)  # type: ignore[arg-type]


def test_the_map_is_copied() -> None:
    native = FakeNativeAead()
    native.protect(FILE_PATH, SERVICE, NAME, b"x")
    files = {NAME: FILE_PATH}
    source = NativeSecretSource._with_native(native, SERVICE, files)
    files["other"] = "/etc/other.secret"
    del files[NAME]
    assert source.find_max_decrypted_length(NAME) == 256
    assert source.find_max_decrypted_length("other") is None


@pytest.mark.parametrize("is_linux", [True, False])
def test_a_library_without_secrets_is_not_supported(is_linux: bool) -> None:
    native = FakeNativeAead(capabilities_value=NativeCapabilities.AEAD | NativeCapabilities.WRAPPED)
    # Off Linux, paths are judged by this platform's rules: give one fully qualified here.
    path = FILE_PATH if is_linux or sys.platform != "win32" else "C:\\keys\\tls-pfx-password.secret"
    with pytest.raises(PlatformNotSupportedError) as caught:
        NativeSecretSource._with_native(native, SERVICE, {NAME: path}, is_linux)
    assert str(caught.value) == _no_secrets_message(is_linux)


def test_without_secrets_linux_blames_the_install_and_elsewhere_the_os_stores_are_named() -> None:
    assert "0.9.4 or later" in _no_secrets_message(True)
    elsewhere = _no_secrets_message(False)
    assert "Linux only" in elsewhere
    assert "CertificateOptions.mac_os" in elsewhere
    assert "CertificateOptions.windows" in elsewhere


def test_the_async_members_give_the_same_answers() -> None:
    source, _ = create(b"async")

    async def run() -> None:
        result = bytearray(256)
        assert await source.decrypt_async(NAME, result) == 5
        assert result[:5] == b"async"
        assert await source.find_max_decrypted_length_async(NAME) == 256
        assert await source.find_max_decrypted_length_async("missing") is None

    asyncio.run(run())


def test_a_certificate_loader_opens_a_pfx_with_its_password_from_the_source() -> None:
    from certificate_test_support import PASSWORD, loader, pfx_options, rsa_key, self_signed
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from hkdfguard_test_support import trusted_directory

    certificate = self_signed(rsa_key())
    # A folder TrustedFile accepts: on Windows pytest's tmp_path grants OWNER RIGHTS, and on Linux it is
    # beneath a /tmp every account can write to; TrustedFile refuses both.
    with trusted_directory() as directory:
        path = directory / "tls.pfx"
        path.write_bytes(pkcs12.serialize_key_and_certificates(b"tls", rsa_key(), certificate, None,
                                                                serialization.BestAvailableEncryption(PASSWORD.encode())))
        source, native = create(PASSWORD.encode())

        with loader(source).load(pfx_options(path, NAME)) as loaded:
            assert loaded.certificate == certificate
    assert native.call_count(CallKind.UNWRAP_SECRET) == 1
