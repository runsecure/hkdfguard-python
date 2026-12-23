"""The rules every native call follows, around a :class:`NativeApi`."""

from __future__ import annotations

import ctypes
from collections.abc import Buffer, Callable
from typing import Final

from hkdfguard.abstractions import CryptographicError
from hkdfguard.native.interop._api import NativeApi, NativeCapabilities
from hkdfguard.native.interop._status import NativeStatus

_INT32_MAX: Final = 0x7FFF_FFFF


def _zero(view: memoryview) -> None:
    if len(view):
        ctypes.memset((ctypes.c_ubyte * len(view)).from_buffer(view), 0, len(view))


def _utf8(value: object, name: str) -> bytes:
    """``value`` as strict UTF-8, for a C string.

    :raises TypeError: ``value`` is not a ``str``
    :raises ValueError: ``value`` holds a NUL, which the native side would end the string at while
        every message here named all of it, or a lone surrogate, which strict UTF-8 can't encode
    """
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str; it is {type(value).__name__}.")
    if "\0" in value:
        raise ValueError(f"{name} contains a NUL character.")
    try:
        return value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise ValueError(f"{name} is not valid Unicode (it has a lone surrogate).") from None


def _algorithm(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"algorithm must be an int (an AeadAlgorithm); it is {type(value).__name__}.")
    # ctypes keeps only the low 32 bits of an int argument: 2**32 + 1 would reach the library as 1.
    if not -_INT32_MAX - 1 <= value <= _INT32_MAX:
        raise ValueError(f"algorithm {value} is out of the native library's range.")
    return int(value)


def _flags(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"flags must be an int; it is {type(value).__name__}.")
    # An unsigned int: ctypes keeps only its low 32 bits, so 2**32 + 1 would reach the library as 1.
    if not 0 <= value <= 0xFFFF_FFFF:
        raise ValueError(f"flags {value} is out of the native library's range.")
    return int(value)


def _readable(data: object, name: str) -> memoryview:
    """``data`` as bytes: any buffer, refused before the native call when its length doesn't fit an int."""
    if data is None:
        raise TypeError(f"{name} must not be None.")
    view = memoryview(data).cast("B")  # type: ignore[arg-type]
    if len(view) > _INT32_MAX:
        raise ValueError(f"{name} is longer than the native library accepts.")
    return view


def _secret_input(data: object, name: str) -> memoryview:
    """A plaintext: the caller's writable buffer or its own ``bytes``, never something this package
    would have to copy."""
    view = _readable(data, name)
    if view.readonly and not isinstance(data, bytes):
        raise TypeError(f"{name} must be a writable buffer (bytearray or memoryview) or bytes, so that no copy of it is made.")
    return view


def _writable(data: object, name: str) -> memoryview:
    if data is None:
        raise TypeError(f"{name} must not be None.")
    view = memoryview(data).cast("B")  # type: ignore[arg-type]
    if view.readonly:
        raise TypeError(f"{name} must be a writable buffer.")
    return view


def _range(view: memoryview) -> tuple[int, int] | None:
    """The memory a writable view covers, for the overlap check; ``None`` when it is empty or read-only
    (``bytes`` can't alias a writable buffer, and any other read-only input is copied before the call)."""
    if view.readonly or not len(view):
        return None
    array = (ctypes.c_ubyte * len(view)).from_buffer(view)
    start = ctypes.addressof(array)
    del array
    return start, start + len(view)


def _refuse_overlap(output: memoryview, name: str, *inputs: memoryview) -> None:
    """The header refuses an output that overlaps an input; refused here before the call."""
    out = _range(output)
    if out is None:
        return
    for view in inputs:
        other = _range(view)
        if other is not None and out[0] < other[1] and other[0] < out[1]:
            raise ValueError(f"{name} must not overlap an input buffer.")


class NativeBinding:
    """The rules every call follows, around a :class:`NativeApi`:

    - Arguments the header calls invalid - a string that isn't a ``str``, has a NUL or a lone
      surrogate, an output that overlaps an input, an input too long for an ``int`` - are refused
      (``TypeError``, ``ValueError``) before any native call.
    - A call into a group the library lacks returns :attr:`NativeStatus.NOT_SUPPORTED` without
      calling native code.
    - The capacity passed is the output's length, and the written count comes back. On failure the
      output is zeroed. A count outside ``0..capacity`` on OK breaks the native contract: the output
      is zeroed and ``CryptographicError`` raised.
    - Nothing here copies plaintext or a secret: callers own those buffers.
    """

    def __init__(self, api: NativeApi) -> None:
        self._api = api

    @property
    def capabilities(self) -> NativeCapabilities:
        return self._api.capabilities

    def _has(self, group: NativeCapabilities) -> bool:
        return (self._api.capabilities & group) == group

    def encrypt(self, service: str, key_file_path: str, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                value: Buffer) -> tuple[NativeStatus, int]:
        a, p, out = _readable(aad, "aad"), _secret_input(plaintext, "plaintext"), _writable(value, "value")
        _refuse_overlap(out, "value", a, p)
        s, k, alg = _utf8(service, "service"), _utf8(key_file_path, "key_file_path"), _algorithm(algorithm)
        if not self._has(NativeCapabilities.AEAD):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.encrypt(s, k, alg, a, p, out), out, "hkdfguard_encrypt")

    def decrypt(self, service: str, key_file_path: str, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                plaintext: Buffer) -> tuple[NativeStatus, int]:
        a, v, out = _readable(aad, "aad"), _readable(value, "value"), _writable(plaintext, "plaintext")
        _refuse_overlap(out, "plaintext", a, v)
        s, k, alg = _utf8(service, "service"), _utf8(key_file_path, "key_file_path"), _algorithm(algorithm)
        if not self._has(NativeCapabilities.AEAD):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.decrypt(s, k, alg, a, v, out), out, "hkdfguard_decrypt")

    def generate_and_wrap_dek(self, service: str, payload: Buffer) -> tuple[NativeStatus, int]:
        out = _writable(payload, "payload")
        s = _utf8(service, "service")
        if not self._has(NativeCapabilities.WRAPPED):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.generate_and_wrap_dek(s, out), out, "hkdfguard_generate_and_wrap_dek")

    def encrypt_wrapped(self, service: str, payload: Buffer, algorithm: int, aad: Buffer, plaintext: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        value: Buffer) -> tuple[NativeStatus, int]:
        w, a, p = _readable(payload, "payload"), _readable(aad, "aad"), _secret_input(plaintext, "plaintext")
        out = _writable(value, "value")
        _refuse_overlap(out, "value", w, a, p)
        s, alg = _utf8(service, "service"), _algorithm(algorithm)
        if not self._has(NativeCapabilities.WRAPPED):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.encrypt_wrapped(s, w, alg, a, p, out), out, "hkdfguard_encrypt_wrapped")

    def decrypt_wrapped(self, service: str, payload: Buffer, algorithm: int, aad: Buffer, value: Buffer,  # noqa: PLR0917 - the native header's own parameters
                        plaintext: Buffer) -> tuple[NativeStatus, int]:
        w, a, v = _readable(payload, "payload"), _readable(aad, "aad"), _readable(value, "value")
        out = _writable(plaintext, "plaintext")
        _refuse_overlap(out, "plaintext", w, a, v)
        s, alg = _utf8(service, "service"), _algorithm(algorithm)
        if not self._has(NativeCapabilities.WRAPPED):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.decrypt_wrapped(s, w, alg, a, v, out), out, "hkdfguard_decrypt_wrapped")

    def release_wrapped_key(self, service: str, payload: Buffer) -> NativeStatus:
        w = _readable(payload, "payload")
        s = _utf8(service, "service")
        if not self._has(NativeCapabilities.WRAPPED):
            return NativeStatus.NOT_SUPPORTED
        return _status(self._api.wrapped_key_release(s, w))

    def open_secret_file(self, path: str, wrapped: Buffer) -> tuple[NativeStatus, int]:
        out = _writable(wrapped, "wrapped")
        p = _utf8(path, "path")
        if not self._has(NativeCapabilities.SECRETS):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.open_secret_file(p, out), out, "hkdfguard_open_secret_file")

    def unwrap_secret(self, service: str, secret_name: str, wrapped: Buffer, secret: Buffer) -> tuple[NativeStatus, int]:
        w, out = _readable(wrapped, "wrapped"), _writable(secret, "secret")
        _refuse_overlap(out, "secret", w)
        s, n = _utf8(service, "service"), _utf8(secret_name, "secret_name")
        if not self._has(NativeCapabilities.SECRETS):
            return NativeStatus.NOT_SUPPORTED, 0
        return self._complete(lambda: self._api.unwrap_secret(s, n, w, out), out, "hkdfguard_unwrap_secret")

    def harden_process(self, flags: int) -> NativeStatus:
        flags = _flags(flags)
        if not self._has(NativeCapabilities.HARDENING):
            return NativeStatus.NOT_SUPPORTED
        return _status(self._api.harden_process(flags))

    @staticmethod
    def _complete(call: Callable[[], tuple[int, int]], output: memoryview, function: str) -> tuple[NativeStatus, int]:
        """Makes the call and holds the native side to its contract: on failure the output is cleared
        (the header promises it untouched, but a library that broke that promise mid-decrypt must not
        leave plaintext behind), and on OK a count outside ``0..capacity`` zeroes it and raises."""
        try:
            status, written = call()
        except BaseException:
            _zero(output)
            raise
        if status != NativeStatus.OK:
            _zero(output)
            return _status(status), written
        if not 0 <= written <= len(output):
            _zero(output)
            raise CryptographicError(f"{function} reported {written} bytes written into a {len(output)}-byte buffer; the result was discarded.")
        return NativeStatus.OK, written


def _status(value: int) -> NativeStatus:
    """The status as a :class:`NativeStatus`: a code this package doesn't know (a newer library's)
    keeps its number, as a pseudo-member."""
    return NativeStatus(value)
