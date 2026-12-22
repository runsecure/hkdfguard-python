"""The native functions, one method each, exactly as the shared header declares them, and the
function groups a loaded library exports."""

from __future__ import annotations

import ctypes
from abc import ABC, abstractmethod
from collections.abc import Buffer, Callable, Iterable
from enum import IntFlag
from typing import Any, Final

_INT32_MAX: Final = 0x7FFF_FFFF


class NativeCapabilities(IntFlag):
    """The function groups the loaded native library exports, found when it is first loaded. A group
    is present only when every function in it is."""

    NONE = 0
    AEAD = 1
    """``hkdfguard_encrypt`` and ``hkdfguard_decrypt`` (ADR-0003)."""
    SECRETS = 2
    """``hkdfguard_open_secret_file`` and ``hkdfguard_unwrap_secret``: Linux only. On macOS and Windows a
    certificate comes from the keychain or the certificate store, which need no password, so their
    libraries never export this group."""
    HARDENING = 4
    """``hkdfguard_harden_process_with_flags``."""
    WRAPPED = 8
    """``hkdfguard_generate_and_wrap_dek``, ``hkdfguard_encrypt_wrapped``, ``hkdfguard_decrypt_wrapped``
    and ``hkdfguard_wrapped_key_release`` (ADR-0005)."""


EXPORTS: Final[tuple[tuple[str, NativeCapabilities], ...]] = (
    ("hkdfguard_encrypt", NativeCapabilities.AEAD),
    ("hkdfguard_decrypt", NativeCapabilities.AEAD),
    ("hkdfguard_open_secret_file", NativeCapabilities.SECRETS),
    ("hkdfguard_unwrap_secret", NativeCapabilities.SECRETS),
    ("hkdfguard_harden_process_with_flags", NativeCapabilities.HARDENING),
    ("hkdfguard_generate_and_wrap_dek", NativeCapabilities.WRAPPED),
    ("hkdfguard_encrypt_wrapped", NativeCapabilities.WRAPPED),
    ("hkdfguard_decrypt_wrapped", NativeCapabilities.WRAPPED),
    ("hkdfguard_wrapped_key_release", NativeCapabilities.WRAPPED),
)
"""Every export this package calls, by name, with its group."""


def capabilities_of(exported: Iterable[str]) -> NativeCapabilities:
    """The groups whose every function is among ``exported``: a group with even one function missing
    is left out whole, so none of its functions is ever called."""
    present = set(exported)
    capabilities = NativeCapabilities.NONE
    for group in NativeCapabilities:
        members = [name for name, owner in EXPORTS if owner == group]
        if members and all(name in present for name in members):
            capabilities |= group
    return capabilities


class NativeApi(ABC):
    """The native functions, one method each, exactly as the shared header declares them. Strings
    are UTF-8 ``bytes`` without a NUL (ctypes adds it); every output's capacity is its length, and
    each call returns ``(status, out_len)``: what was written or, on a too-small buffer, needed.
    Nothing here validates anything: :class:`~hkdfguard.native.interop._binding.NativeBinding`
    does, before it calls and after. A method is called only when :attr:`capabilities` has its group.

    :class:`CtypesNativeApi` calls the loaded library; tests use a fake.
    """

    @property
    @abstractmethod
    def capabilities(self) -> NativeCapabilities: ...

    @abstractmethod
    def encrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def decrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def generate_and_wrap_dek(self, service: bytes, output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def encrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def decrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def wrapped_key_release(self, service: bytes, payload: Buffer) -> int: ...

    @abstractmethod
    def open_secret_file(self, path: bytes, output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def unwrap_secret(self, service: bytes, secret_name: bytes, wrapped: Buffer, output: memoryview) -> tuple[int, int]: ...

    @abstractmethod
    def harden_process(self, flags: int) -> int: ...


_P = ctypes.c_void_p
_I = ctypes.c_int
_S = ctypes.c_char_p
_PI = ctypes.POINTER(ctypes.c_int)

_SIGNATURES: Final[dict[str, list[Any]]] = {
    "hkdfguard_encrypt": [_S, _S, _I, _P, _I, _P, _I, _P, _PI],
    "hkdfguard_decrypt": [_S, _S, _I, _P, _I, _P, _I, _P, _PI],
    "hkdfguard_generate_and_wrap_dek": [_S, _P, _PI],
    "hkdfguard_encrypt_wrapped": [_S, _P, _I, _I, _P, _I, _P, _I, _P, _PI],
    "hkdfguard_decrypt_wrapped": [_S, _P, _I, _I, _P, _I, _P, _I, _P, _PI],
    "hkdfguard_wrapped_key_release": [_S, _P, _I],
    "hkdfguard_open_secret_file": [_S, _P, _PI],
    "hkdfguard_unwrap_secret": [_S, _S, _P, _I, _P, _PI],
    "hkdfguard_harden_process_with_flags": [ctypes.c_uint],
}


def _input(data: Buffer) -> tuple[Any, int]:
    """A pointer to ``data`` for the native side to read, and its length. A writable buffer is passed
    in place and so is ``bytes``; any other read-only buffer (an AAD or value in a read-only view)
    is copied, which is never a secret: a plaintext reaches here writable or as the caller's own
    ``bytes``."""
    view = memoryview(data).cast("B")
    length = len(view)
    if length == 0:
        return None, 0
    if not view.readonly:
        return (ctypes.c_ubyte * length).from_buffer(view), length
    if isinstance(data, bytes):
        return data, length
    return view.tobytes(), length


def _output(output: memoryview) -> tuple[Any, ctypes.c_int]:
    """A pointer the native side writes through straight into the caller's buffer, and its in/out length."""
    length = len(output)
    pointer = (ctypes.c_ubyte * length).from_buffer(output) if length else None
    return pointer, ctypes.c_int(min(length, _INT32_MAX))


class CtypesNativeApi(NativeApi):
    """Calls the native library through the functions of the handle its platform's loader verified
    and loaded: each is looked up on that handle, never through a library search, so nothing but the
    verified image can answer a call. An export the library lacks leaves its group out of
    :attr:`capabilities`; such a function is never called. Outputs are written straight into the
    caller's buffers; no input is copied unless it arrives as a read-only view that isn't ``bytes``."""

    def __init__(self, library: Any) -> None:
        self._functions: dict[str, Callable[..., int]] = {}
        for name, _ in EXPORTS:
            try:
                function = library[name]
            except AttributeError:
                continue
            function.argtypes = _SIGNATURES[name]
            function.restype = ctypes.c_int
            self._functions[name] = function
        self._capabilities = capabilities_of(self._functions)

    @property
    def capabilities(self) -> NativeCapabilities:
        return self._capabilities

    def encrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                output: memoryview) -> tuple[int, int]:
        a, a_len = _input(aad)
        p, p_len = _input(plaintext)
        o, o_len = _output(output)
        status = self._functions["hkdfguard_encrypt"](service, key_file_path, algorithm, a, a_len, p, p_len, o, ctypes.byref(o_len))
        return status, o_len.value

    def decrypt(self, service: bytes, key_file_path: bytes, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                output: memoryview) -> tuple[int, int]:
        a, a_len = _input(aad)
        v, v_len = _input(value)
        o, o_len = _output(output)
        status = self._functions["hkdfguard_decrypt"](service, key_file_path, algorithm, a, a_len, v, v_len, o, ctypes.byref(o_len))
        return status, o_len.value

    def generate_and_wrap_dek(self, service: bytes, output: memoryview) -> tuple[int, int]:
        o, o_len = _output(output)
        status = self._functions["hkdfguard_generate_and_wrap_dek"](service, o, ctypes.byref(o_len))
        return status, o_len.value

    def encrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        output: memoryview) -> tuple[int, int]:
        w, w_len = _input(payload)
        a, a_len = _input(aad)
        p, p_len = _input(plaintext)
        o, o_len = _output(output)
        status = self._functions["hkdfguard_encrypt_wrapped"](service, w, w_len, algorithm, a, a_len, p, p_len, o, ctypes.byref(o_len))
        return status, o_len.value

    def decrypt_wrapped(self, service: bytes, payload: Buffer, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        output: memoryview) -> tuple[int, int]:
        w, w_len = _input(payload)
        a, a_len = _input(aad)
        v, v_len = _input(value)
        o, o_len = _output(output)
        status = self._functions["hkdfguard_decrypt_wrapped"](service, w, w_len, algorithm, a, a_len, v, v_len, o, ctypes.byref(o_len))
        return status, o_len.value

    def wrapped_key_release(self, service: bytes, payload: Buffer) -> int:
        w, w_len = _input(payload)
        return self._functions["hkdfguard_wrapped_key_release"](service, w, w_len)

    def open_secret_file(self, path: bytes, output: memoryview) -> tuple[int, int]:
        o, o_len = _output(output)
        status = self._functions["hkdfguard_open_secret_file"](path, o, ctypes.byref(o_len))
        return status, o_len.value

    def unwrap_secret(self, service: bytes, secret_name: bytes, wrapped: Buffer, output: memoryview) -> tuple[int, int]:
        w, w_len = _input(wrapped)
        o, o_len = _output(output)
        status = self._functions["hkdfguard_unwrap_secret"](service, secret_name, w, w_len, o, ctypes.byref(o_len))
        return status, o_len.value

    def harden_process(self, flags: int) -> int:
        return self._functions["hkdfguard_harden_process_with_flags"](ctypes.c_uint(flags))
