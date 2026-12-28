"""NativeBinding's rules, against a fake NativeApi: argument checks before any call, the capability
short-circuit, zeroing on failure and on a broken written count, and unknown statuses kept."""

from __future__ import annotations

from collections.abc import Buffer, Callable
from typing import Any

import pytest
from hkdfguard.abstractions import AeadAlgorithm, CryptographicError
from hkdfguard.native.interop import HkdfGuardNative, NativeCapabilities, NativeStatus
from hkdfguard.native.interop._api import EXPORTS, NativeApi, capabilities_of
from hkdfguard.native.interop._binding import NativeBinding

ALL = NativeCapabilities.AEAD | NativeCapabilities.SECRETS | NativeCapabilities.HARDENING | NativeCapabilities.WRAPPED
ALG = AeadAlgorithm.AES_256_GCM


class FakeApi(NativeApi):
    """Fills each output with 0xAA, then answers ``status`` and ``written`` (default: the output's
    length). Records each call's name and arguments."""

    def __init__(self, capabilities: NativeCapabilities = ALL, status: int = 0, written: int | None = None) -> None:
        self._capabilities = capabilities
        self.status = status
        self.written = written
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.raise_error: BaseException | None = None

    @property
    def capabilities(self) -> NativeCapabilities:
        return self._capabilities

    def _answer(self, name: str, args: tuple[Any, ...], output: memoryview) -> tuple[int, int]:
        self.calls.append((name, args))
        output[:] = b"\xaa" * len(output)
        if self.raise_error is not None:
            raise self.raise_error
        return self.status, len(output) if self.written is None else self.written

    def encrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, plaintext: Buffer,
                output: memoryview) -> tuple[int, int]:
        return self._answer("encrypt", (service, key_file_path, algorithm, bytes(aad), bytes(plaintext)), output)

    def decrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, value: Buffer,
                output: memoryview) -> tuple[int, int]:
        return self._answer("decrypt", (service, key_file_path, algorithm, bytes(aad), bytes(value)), output)

    def generate_and_wrap_dek(self, service: bytes, output: memoryview) -> tuple[int, int]:
        return self._answer("generate_and_wrap_dek", (service,), output)

    def encrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, plaintext: Buffer,
                        output: memoryview) -> tuple[int, int]:
        return self._answer("encrypt_wrapped", (service, bytes(payload), algorithm, bytes(aad), bytes(plaintext)), output)

    def decrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, value: Buffer,
                        output: memoryview) -> tuple[int, int]:
        return self._answer("decrypt_wrapped", (service, bytes(payload), algorithm, bytes(aad), bytes(value)), output)

    def wrapped_key_release(self, service: bytes, payload: Buffer) -> int:
        self.calls.append(("wrapped_key_release", (service, bytes(payload))))
        return self.status

    def open_secret_file(self, path: bytes, output: memoryview) -> tuple[int, int]:
        return self._answer("open_secret_file", (path,), output)

    def unwrap_secret(self, service: bytes, secret_name: bytes, wrapped: Buffer, output: memoryview) -> tuple[int, int]:
        return self._answer("unwrap_secret", (service, secret_name, bytes(wrapped)), output)

    def harden_process(self, flags: int) -> int:
        self.calls.append(("harden_process", (flags,)))
        return self.status


# Each output-writing method, as (name, group, call(binding, output)).
Call = Callable[[NativeBinding, bytearray], tuple[NativeStatus, int]]
CALLS: list[tuple[str, NativeCapabilities, Call]] = [
    ("encrypt", NativeCapabilities.AEAD, lambda b, o: b.encrypt("svc", "/k", ALG, b"aad", bytearray(b"pt"), o)),
    ("decrypt", NativeCapabilities.AEAD, lambda b, o: b.decrypt("svc", "/k", ALG, b"aad", b"value", o)),
    ("generate_and_wrap_dek", NativeCapabilities.WRAPPED, lambda b, o: b.generate_and_wrap_dek("svc", o)),
    ("encrypt_wrapped", NativeCapabilities.WRAPPED, lambda b, o: b.encrypt_wrapped("svc", b"payload", ALG, b"aad", bytearray(b"pt"), o)),
    ("decrypt_wrapped", NativeCapabilities.WRAPPED, lambda b, o: b.decrypt_wrapped("svc", b"payload", ALG, b"aad", b"value", o)),
    ("open_secret_file", NativeCapabilities.SECRETS, lambda b, o: b.open_secret_file("/s", o)),
    ("unwrap_secret", NativeCapabilities.SECRETS, lambda b, o: b.unwrap_secret("svc", "name", b"wrapped", o)),
]
IDS = [name for name, _, _ in CALLS]


# --- Capabilities -----------------------------------------------------------------------------------


def test_every_group_is_present_when_every_export_is() -> None:
    assert capabilities_of(name for name, _ in EXPORTS) == ALL


@pytest.mark.parametrize(("missing", "group"), EXPORTS, ids=[name for name, _ in EXPORTS])
def test_one_missing_export_drops_its_whole_group_and_no_other(missing: str, group: NativeCapabilities) -> None:
    assert capabilities_of(name for name, _ in EXPORTS if name != missing) == ALL & ~group


def test_nothing_exported_is_no_group() -> None:
    assert capabilities_of([]) == NativeCapabilities.NONE


@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_a_missing_group_answers_not_supported_without_a_native_call(name: str, group: NativeCapabilities, call: Call) -> None:
    api = FakeApi(ALL & ~group)
    output = bytearray(8)
    assert call(NativeBinding(api), output) == (NativeStatus.NOT_SUPPORTED, 0)
    assert api.calls == []
    assert output == bytearray(8)


def test_release_and_hardening_answer_not_supported_without_their_groups() -> None:
    api = FakeApi(NativeCapabilities.NONE)
    binding = NativeBinding(api)
    assert binding.release_wrapped_key("svc", b"payload") is NativeStatus.NOT_SUPPORTED
    assert binding.harden_process(0) is NativeStatus.NOT_SUPPORTED
    assert api.calls == []


# --- Arguments --------------------------------------------------------------------------------------


def test_strings_go_as_utf8_and_buffers_as_given() -> None:
    api = FakeApi()
    plaintext = bytearray(b"secret")
    NativeBinding(api).encrypt("sérvice", "/clé", ALG, memoryview(b"aad"), plaintext, bytearray(4))
    assert api.calls == [("encrypt", ("sérvice".encode(), "/clé".encode(), int(ALG), b"aad", b"secret"))]
    assert plaintext == bytearray(b"secret"), "the binding never zeroes the caller's plaintext"


@pytest.mark.parametrize("bad", [None, b"svc", 3], ids=["None", "bytes", "int"])
def test_a_service_that_is_not_a_str_is_refused_before_the_call(bad: object) -> None:
    api = FakeApi()
    with pytest.raises(TypeError, match="service must be a str"):
        NativeBinding(api).generate_and_wrap_dek(bad, bytearray(8))  # type: ignore[arg-type]
    assert api.calls == []


@pytest.mark.parametrize(("bad", "message"), [("a\0b", "NUL"), ("a\ud800", "lone surrogate")], ids=["NUL", "surrogate"])
def test_a_string_with_a_nul_or_a_lone_surrogate_is_refused_before_the_call(bad: str, message: str) -> None:
    api = FakeApi()
    binding = NativeBinding(api)
    with pytest.raises(ValueError, match=message):
        binding.decrypt("svc", bad, ALG, b"", b"v", bytearray(8))
    with pytest.raises(ValueError, match=message):
        binding.unwrap_secret("svc", bad, b"w", bytearray(8))
    with pytest.raises(ValueError, match=message):
        binding.open_secret_file(bad, bytearray(8))
    assert api.calls == []


@pytest.mark.parametrize("bad", [True, 1.0, "1"], ids=["bool", "float", "str"])
def test_an_algorithm_that_is_not_an_int_is_refused(bad: object) -> None:
    api = FakeApi()
    with pytest.raises(TypeError, match="algorithm"):
        NativeBinding(api).decrypt("svc", "/k", bad, b"", b"v", bytearray(8))  # type: ignore[arg-type]
    assert api.calls == []


@pytest.mark.parametrize("bad", [2**31, 2**32 + 1, -(2**31) - 1], ids=["int32-max-plus-one", "wraps-to-1", "below-int32-min"])
def test_an_algorithm_out_of_the_c_int_range_is_refused_rather_than_truncated(bad: int) -> None:
    api = FakeApi()
    binding = NativeBinding(api)
    with pytest.raises(ValueError, match="out of the native library's range"):
        binding.decrypt("svc", "/k", bad, b"", b"v", bytearray(8))
    with pytest.raises(ValueError, match="out of the native library's range"):
        binding.encrypt_wrapped("svc", b"w", bad, b"", bytearray(b"p"), bytearray(64))
    assert api.calls == []


def test_a_none_input_is_refused() -> None:
    api = FakeApi()
    with pytest.raises(TypeError, match="aad must not be None"):
        NativeBinding(api).decrypt("svc", "/k", ALG, None, b"v", bytearray(8))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="plaintext must not be None"):
        NativeBinding(api).decrypt("svc", "/k", ALG, b"", b"v", None)  # type: ignore[arg-type]
    assert api.calls == []


@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_a_read_only_output_is_refused(name: str, group: NativeCapabilities, call: Call) -> None:
    api = FakeApi()
    with pytest.raises(TypeError, match="writable"):
        call(NativeBinding(api), bytes(8))  # type: ignore[arg-type]
    assert api.calls == []


def test_a_read_only_view_of_a_plaintext_is_refused_so_no_copy_is_made() -> None:
    api = FakeApi()
    plaintext = memoryview(bytearray(b"secret")).toreadonly()
    with pytest.raises(TypeError, match="no copy"):
        NativeBinding(api).encrypt("svc", "/k", ALG, b"", plaintext, bytearray(64))
    with pytest.raises(TypeError, match="no copy"):
        NativeBinding(api).encrypt_wrapped("svc", b"p", ALG, b"", plaintext, bytearray(64))
    assert api.calls == []


def test_a_plaintext_given_as_bytes_is_accepted() -> None:
    api = FakeApi()
    NativeBinding(api).encrypt("svc", "/k", ALG, b"", b"secret", bytearray(64))
    assert api.calls[0][1][4] == b"secret"


def test_an_output_that_overlaps_an_input_is_refused() -> None:
    api = FakeApi()
    buffer = bytearray(64)
    view = memoryview(buffer)
    binding = NativeBinding(api)
    with pytest.raises(ValueError, match="overlap"):
        binding.encrypt("svc", "/k", ALG, b"", view[0:16], view[8:64])
    with pytest.raises(ValueError, match="overlap"):
        binding.decrypt_wrapped("svc", view[60:64], ALG, b"", b"v", view[0:61])
    with pytest.raises(ValueError, match="overlap"):
        binding.unwrap_secret("svc", "n", view[10:20], view[0:11])
    assert api.calls == []


def test_adjacent_buffers_do_not_overlap() -> None:
    api = FakeApi()
    view = memoryview(bytearray(64))
    NativeBinding(api).encrypt("svc", "/k", ALG, b"", view[0:16], view[16:64])
    assert len(api.calls) == 1


# --- Completion -------------------------------------------------------------------------------------


@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_ok_returns_the_count_and_keeps_the_output(name: str, group: NativeCapabilities, call: Call) -> None:
    api = FakeApi(written=5)
    output = bytearray(8)
    assert call(NativeBinding(api), output) == (NativeStatus.OK, 5)
    assert output == b"\xaa" * 8
    assert api.calls[0][0] == name


@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_a_failure_zeroes_the_output(name: str, group: NativeCapabilities, call: Call) -> None:
    api = FakeApi(status=NativeStatus.CIPHERTEXT_AUTH_FAILED, written=3)
    output = bytearray(8)
    assert call(NativeBinding(api), output) == (NativeStatus.CIPHERTEXT_AUTH_FAILED, 3)
    assert output == bytearray(8)


@pytest.mark.parametrize("written", [-1, 9, 2**31 - 1], ids=["negative", "one-past", "huge"])
@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_ok_with_a_count_outside_the_buffer_zeroes_it_and_raises(name: str, group: NativeCapabilities, call: Call, written: int) -> None:
    api = FakeApi(written=written)
    output = bytearray(8)
    with pytest.raises(CryptographicError, match=f"hkdfguard_{name}.*{written} bytes.*8-byte buffer"):
        call(NativeBinding(api), output)
    assert output == bytearray(8)


@pytest.mark.parametrize(("name", "group", "call"), CALLS, ids=IDS)
def test_an_exception_from_the_call_zeroes_the_output(name: str, group: NativeCapabilities, call: Call) -> None:
    api = FakeApi()
    api.raise_error = KeyboardInterrupt()
    output = bytearray(8)
    with pytest.raises(KeyboardInterrupt):
        call(NativeBinding(api), output)
    assert output == bytearray(8)


def test_a_status_this_package_does_not_know_keeps_its_number() -> None:
    api = FakeApi(status=-200)
    status, _ = NativeBinding(api).generate_and_wrap_dek("svc", bytearray(8))
    assert isinstance(status, NativeStatus)
    assert int(status) == -200
    assert status.name == "UNKNOWN_-200"
    assert NativeBinding(api).release_wrapped_key("svc", b"p") == -200
    assert NativeBinding(api).harden_process(0) == -200


def test_release_and_hardening_pass_their_arguments() -> None:
    api = FakeApi()
    binding = NativeBinding(api)
    assert binding.release_wrapped_key("svc", bytearray(b"payload")) is NativeStatus.OK
    assert binding.harden_process(HkdfGuardNative.HARDEN_REQUIRE_PROTECTED_SIGNATURE) is NativeStatus.OK
    assert api.calls == [("wrapped_key_release", (b"svc", b"payload")), ("harden_process", (1,))]


# --- HkdfGuardNative's own arithmetic ---------------------------------------------------------------


@pytest.mark.parametrize(("length", "expected"), [(0, 40), (1, 40), (2, 40), (3, 44), (32, 80), (HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH, 2_147_483_644)])
def test_aead_value_length_is_the_base64_of_nonce_ciphertext_and_tag(length: int, expected: int) -> None:
    assert HkdfGuardNative.aead_value_length(length) == expected
    assert expected + 1 <= 2**31 - 1


@pytest.mark.parametrize("length", [-1, HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH + 1])
def test_aead_value_length_refuses_a_length_out_of_range(length: int) -> None:
    with pytest.raises(ValueError, match="plaintext_length"):
        HkdfGuardNative.aead_value_length(length)


def test_hkdfguard_native_is_not_instantiable() -> None:
    with pytest.raises(TypeError):
        HkdfGuardNative()


@pytest.mark.parametrize("bad", [2**32, 2**32 + 1, -1], ids=["uint32-max-plus-one", "wraps-to-1", "negative"])
def test_hardening_flags_out_of_the_c_uint_range_are_refused_rather_than_truncated(bad: int) -> None:
    api = FakeApi()
    with pytest.raises(ValueError, match="out of the native library's range"):
        NativeBinding(api).harden_process(bad)
    with pytest.raises(TypeError, match="flags must be an int"):
        NativeBinding(api).harden_process(True)
    assert api.calls == []
