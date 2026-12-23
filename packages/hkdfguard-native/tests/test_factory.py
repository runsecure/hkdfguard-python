"""NativeCryptoProviderFactory (native-integration-v1 §6.1, §6.2, §8.5): argument checks,
capabilities, the open probe, the process-wide algorithm map and native ephemeral key creation."""

from __future__ import annotations

import sys
from collections.abc import Buffer
from concurrent.futures import ThreadPoolExecutor

import pytest
from hkdfguard.abstractions import AeadAlgorithm, AeadValue, CryptographicError, CryptoProvider, InvalidKeyFileError, PlatformNotSupportedError
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.native import NativeCryptoProvider, NativeCryptoProviderFactory
from hkdfguard.native._factory import _is_fully_qualified
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus
from native_fake_test_support import ALGORITHMS, SERVICE, CallKind, FakeNativeAead, unique_path


def factory(native: FakeNativeAead) -> NativeCryptoProviderFactory:
    return NativeCryptoProviderFactory._with_native(native)


def test_open_key_file_probes_with_an_empty_plaintext_under_the_open_aad() -> None:
    native = FakeNativeAead()
    path = unique_path()

    with factory(native).open_key_file(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305) as provider:
        [probe] = native.calls
        assert probe.is_probe
        assert (probe.service, probe.key_file_path, probe.algorithm) == (SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305)
        assert probe.output_length == AeadValue.MIN_LENGTH + 1
        assert isinstance(provider, NativeCryptoProvider)
        assert provider.key_file_path == path


def test_the_probe_value_is_zeroed_after_the_open() -> None:
    native = FakeNativeAead()
    factory(native).open_key_file(SERVICE, unique_path(), AeadAlgorithm.AES_256_GCM).close()

    [probe] = native.calls
    assert isinstance(probe.output, bytearray)
    assert probe.output == bytearray(len(probe.output))


@pytest.mark.parametrize(("status", "expected"), [
    (NativeStatus.FILE_NOT_FOUND, FileNotFoundError),
    (NativeStatus.FILE_OUTSIDE_ROOTS, PermissionError),
    (NativeStatus.FILE_MALFORMED, InvalidKeyFileError),
    (NativeStatus.ALGORITHM_UNSUPPORTED, PlatformNotSupportedError),
    (NativeStatus.KEK_ACCESS_DENIED, CryptographicError),
])
def test_a_failed_probe_fails_the_open_with_the_open_phases_exception(status: NativeStatus, expected: type[Exception]) -> None:
    native = FakeNativeAead(intercept=lambda _: status)

    with pytest.raises(Exception) as caught:
        factory(native).open_key_file(SERVICE, unique_path(), AeadAlgorithm.AES_256_GCM)

    assert type(caught.value) is expected


@pytest.mark.parametrize(("service", "path", "algorithm", "expected"), [
    ("", None, AeadAlgorithm.AES_256_GCM, ValueError),
    ("bad service!", None, AeadAlgorithm.AES_256_GCM, ValueError),
    (None, None, AeadAlgorithm.AES_256_GCM, TypeError),
    (SERVICE, "", AeadAlgorithm.AES_256_GCM, ValueError),
    (SERVICE, "keys/relative.key", AeadAlgorithm.AES_256_GCM, ValueError),
    (SERVICE, "NUL", AeadAlgorithm.AES_256_GCM, ValueError),
    (SERVICE, b"/keys/a.key", AeadAlgorithm.AES_256_GCM, TypeError),
    (SERVICE, None, 99, ValueError),
    (SERVICE, None, 0, ValueError),
    (SERVICE, None, True, ValueError),
    (SERVICE, None, "AES_256_GCM", ValueError),
], ids=["empty-service", "bad-service", "none-service", "empty-path", "relative-path", "nul-in-path", "bytes-path",
        "algorithm-99", "algorithm-0", "algorithm-bool", "algorithm-str"])
def test_open_key_file_refuses_bad_arguments_before_the_library(service: object, path: object, algorithm: object, expected: type[Exception]) -> None:
    native = FakeNativeAead()
    if path is None:
        path = unique_path()
    elif path == "NUL":
        path = unique_path() + "\0x"

    with pytest.raises(expected):
        factory(native).open_key_file(service, path, algorithm)  # type: ignore[arg-type]
    assert native.calls == []


def test_an_algorithm_given_as_its_number_is_that_algorithm() -> None:
    with factory(FakeNativeAead()).open_key_file(SERVICE, unique_path(), 2) as provider:  # type: ignore[arg-type]
        assert provider.algorithm is AeadAlgorithm.CHACHA20_POLY1305


@pytest.mark.parametrize(("path", "platform", "qualified"), [
    ("/etc/hkdfguard/keys/a.key", "linux", True),
    ("/a", "darwin", True),
    ("keys/a.key", "linux", False),
    ("./a.key", "darwin", False),
    ("C:\\a.key", "linux", False),
    ("C:\\HkdfGuardKeys\\a.key", "win32", True),
    ("c:/HkdfGuardKeys/a.key", "win32", True),
    ("\\\\server\\share\\a.key", "win32", True),
    ("\\\\?\\C:\\a.key", "win32", True),
    ("C:a.key", "win32", False),
    ("\\a.key", "win32", False),
    ("a.key", "win32", False),
    ("/a.key", "win32", False),
])
def test_a_path_is_fully_qualified_only_where_it_names_one_place_whatever_the_current_directory(path: str, platform: str, qualified: bool) -> None:
    assert _is_fully_qualified(path, platform) is qualified


def test_open_key_file_without_the_aead_group_is_not_supported() -> None:
    native = FakeNativeAead(capabilities_value=NativeCapabilities.SECRETS | NativeCapabilities.WRAPPED)

    with pytest.raises(PlatformNotSupportedError, match=r"0\.9\.4"):
        factory(native).open_key_file(SERVICE, unique_path(), AeadAlgorithm.AES_256_GCM)
    assert native.calls == []


def test_a_key_file_opened_under_the_other_algorithm_is_refused_even_through_another_factory() -> None:
    path = unique_path()
    with factory(FakeNativeAead()).open_key_file(SERVICE, path, AeadAlgorithm.AES_256_GCM):
        native = FakeNativeAead()

        with pytest.raises(RuntimeError) as caught:
            factory(native).open_key_file(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305)

        assert path in str(caught.value)
        assert "AES_256_GCM" in str(caught.value)
        assert native.calls == []


@pytest.mark.skipif(sys.platform != "win32", reason="Windows compares key file paths ignoring case.")
def test_on_windows_a_key_file_path_in_other_case_is_the_same_key_file() -> None:
    path = unique_path()
    factory(FakeNativeAead()).open_key_file(SERVICE, path, AeadAlgorithm.AES_256_GCM).close()

    with pytest.raises(RuntimeError):
        factory(FakeNativeAead()).open_key_file(SERVICE, path.lower(), AeadAlgorithm.CHACHA20_POLY1305)


def test_a_key_file_opened_again_under_the_same_algorithm_succeeds() -> None:
    path = unique_path()
    f = factory(FakeNativeAead())
    with f.open_key_file(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305), f.open_key_file(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305) as second:
        assert second.algorithm is AeadAlgorithm.CHACHA20_POLY1305


def test_the_same_file_under_another_service_is_another_key() -> None:
    path = unique_path()
    f = factory(FakeNativeAead())
    with f.open_key_file(SERVICE, path, AeadAlgorithm.AES_256_GCM), f.open_key_file("other.service", path, AeadAlgorithm.CHACHA20_POLY1305) as second:
        assert second.algorithm is AeadAlgorithm.CHACHA20_POLY1305


def test_a_failed_open_records_no_algorithm() -> None:
    path = unique_path()
    with pytest.raises(FileNotFoundError):
        factory(FakeNativeAead(intercept=lambda _: NativeStatus.FILE_NOT_FOUND)).open_key_file(SERVICE, path, AeadAlgorithm.AES_256_GCM)

    with factory(FakeNativeAead()).open_key_file(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305) as provider:
        assert provider.algorithm is AeadAlgorithm.CHACHA20_POLY1305


def test_concurrent_opens_under_both_algorithms_leave_one_algorithm_per_file() -> None:
    path = unique_path()
    f = factory(FakeNativeAead())

    def open_one(i: int) -> CryptoProvider | None:
        try:
            return f.open_key_file(SERVICE, path, AeadAlgorithm.AES_256_GCM if i % 2 == 0 else AeadAlgorithm.CHACHA20_POLY1305)
        except RuntimeError:
            return None

    with ThreadPoolExecutor(8) as pool:
        providers = [p for p in pool.map(open_one, range(32)) if p is not None]

    assert providers
    assert len({p.algorithm for p in providers}) == 1
    for p in providers:
        p.close()


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_create_native_ephemeral_wraps_a_dek_copies_the_payload_to_its_exact_length_and_probes_it(algorithm: AeadAlgorithm) -> None:
    native = FakeNativeAead(payload_length=97)

    with factory(native).create_native_ephemeral(SERVICE, algorithm) as provider:
        generate, probe = native.calls
        assert generate.kind is CallKind.GENERATE_AND_WRAP_DEK
        assert generate.output_length == HkdfGuardNative.WRAPPED_MAX_LENGTH
        assert probe.is_probe
        assert probe.algorithm is algorithm
        assert probe.payload == native.generated_payloads[0]  # exactly 97 bytes
        assert isinstance(provider, NativeCryptoProvider)
        assert provider._is_wrapped
        assert provider.key_file_path is None


def test_the_generate_buffer_is_zeroed_once_the_payload_is_copied() -> None:
    native = FakeNativeAead()
    factory(native).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM).close()

    generate = native.calls[0]
    assert isinstance(generate.output, bytearray)
    assert generate.output == bytearray(HkdfGuardNative.WRAPPED_MAX_LENGTH)


@pytest.mark.parametrize(("status", "expected"), [
    (NativeStatus.KEK_NOT_FOUND, CryptographicError),
    (NativeStatus.SESSION_LIMIT_REACHED, CryptographicError),
    (NativeStatus.NOT_SUPPORTED, PlatformNotSupportedError),
])
def test_a_failed_generate_fails_the_create(status: NativeStatus, expected: type[Exception]) -> None:
    native = FakeNativeAead(intercept=lambda c: status if c.kind is CallKind.GENERATE_AND_WRAP_DEK else None)

    with pytest.raises(Exception) as caught:
        factory(native).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM)

    assert type(caught.value) is expected
    assert len(native.calls) == 1


class LyingGenerate(FakeNativeAead):
    reported = 0

    def generate_and_wrap_dek(self, service: str, payload: Buffer) -> tuple[NativeStatus, int]:
        return NativeStatus.OK, self.reported


@pytest.mark.parametrize("reported", [0, -1, HkdfGuardNative.WRAPPED_MAX_LENGTH + 1])
def test_a_payload_length_outside_the_buffer_is_refused(reported: int) -> None:
    native = LyingGenerate()
    native.reported = reported

    with pytest.raises(CryptographicError, match=f"{reported} bytes"):
        factory(native).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM)


def test_a_failed_probe_of_a_native_ephemeral_key_releases_it_and_fails_the_create() -> None:
    native = FakeNativeAead(intercept=lambda c: NativeStatus.MEMORY_PROTECTION_FAILED if c.is_probe else None)

    with pytest.raises(CryptographicError, match="protect the key's memory"):
        factory(native).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM)

    [release] = [c for c in native.calls if c.kind is CallKind.RELEASE_WRAPPED_KEY]
    assert release.payload == native.generated_payloads[0]  # released before it was zeroed
    assert isinstance(release.payload_object, bytearray) and not any(release.payload_object)


def test_create_native_ephemeral_without_the_wrapped_group_is_not_supported() -> None:
    native = FakeNativeAead(capabilities_value=NativeCapabilities.AEAD)

    with pytest.raises(PlatformNotSupportedError, match="native ephemeral keys"):
        factory(native).create_native_ephemeral(SERVICE, AeadAlgorithm.AES_256_GCM)
    assert native.calls == []


def test_create_native_ephemeral_refuses_bad_arguments_before_the_library() -> None:
    native = FakeNativeAead()
    f = factory(native)

    with pytest.raises(ValueError):
        f.create_native_ephemeral("", AeadAlgorithm.AES_256_GCM)
    with pytest.raises(ValueError):
        f.create_native_ephemeral(SERVICE, 0)  # type: ignore[arg-type]
    assert native.calls == []


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_create_ephemeral_is_a_managed_key_needing_no_library(algorithm: AeadAlgorithm) -> None:
    native = FakeNativeAead(capabilities_value=NativeCapabilities.NONE)

    with factory(native).create_ephemeral(algorithm) as provider:
        assert isinstance(provider, InMemoryCryptoProvider)
        assert provider.algorithm is algorithm
    assert native.calls == []


def test_the_default_factory_uses_the_installed_library() -> None:
    from hkdfguard.native._aead import INSTALLED

    assert NativeCryptoProviderFactory()._native is INSTALLED
