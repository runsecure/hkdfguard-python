"""Whether a PKCS#12 file is protected by its password, read before it is loaded: the loader accepts a
file with no MAC, and a private key in a plain keyBag, whatever password it is given, so a file that was
never protected - or one swapped for such - would load as if it were. .NET's ``Pkcs12Protection``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from hkdfguard.abstractions import ArrayUtility

OID_DATA: Final = bytes.fromhex("2a864886f70d010701")  # 1.2.840.113549.1.7.1
OID_KEY_BAG: Final = bytes.fromhex("2a864886f70d010c0a0101")  # 1.2.840.113549.1.12.10.1.1
_OID_SAFE_CONTENTS_BAG: Final = bytes.fromhex("2a864886f70d010c0a0106")  # 1.2.840.113549.1.12.10.1.6

# How deep safeContentsBags may nest: real files don't nest them at all, and a deeper one is refused
# rather than read without bound.
_MAX_NESTING: Final = 8
# How deep indefinite-length elements, and the pieces of a constructed OCTET STRING, may nest.
_MAX_BER_DEPTH: Final = 32

_INTEGER: Final = 0x02
_OCTET_STRING: Final = 0x04
_OBJECT_IDENTIFIER: Final = 0x06
_CONSTRUCTED_OCTET_STRING: Final = 0x24
_SEQUENCE: Final = 0x30


def unprotected(pfx: memoryview) -> str | None:
    """``None`` when ``pfx`` carries a MAC and holds no private key in the clear: every key is in a
    pkcs8ShroudedKeyBag, or in a safe that is itself encrypted. Otherwise why it doesn't, to be put in
    an exception; never anything read from the file. Anything copied out of ``pfx``, which may hold a
    key in the clear, is zeroed."""
    try:
        # PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
        contents, _ = _expect(pfx, _SEQUENCE)
        version, contents = _expect(contents, _INTEGER)
        if int.from_bytes(version, signed=True) != 3:
            return "it isn't a version 3 PKCS#12 file"
        auth_safe, after_auth_safe = _expect(contents, _SEQUENCE)
        if not after_auth_safe:
            return "it has no MAC, so its password protects nothing that is checked"
        content_type, content = _content_info(auth_safe)
        if content_type != OID_DATA:
            return "its contents are signed with a key, not protected by a password"
        return _with_octets(content, _check_authenticated_safe)
    except _MalformedError:
        return "it isn't a PKCS#12 file"


class _MalformedError(ValueError):
    pass


def _check_authenticated_safe(authenticated_safe: memoryview) -> str | None:
    # AuthenticatedSafe ::= SEQUENCE OF ContentInfo. Only a plain data ContentInfo is readable without
    # the password; encryptedData and envelopedData are protected.
    safes, _ = _expect(authenticated_safe, _SEQUENCE)
    while safes:
        info, safes = _expect(safes, _SEQUENCE)
        content_type, content = _content_info(info)
        if content_type != OID_DATA:
            continue
        reason = _with_octets(content, lambda safe: _check_safe_contents(safe, 0))
        if reason is not None:
            return reason
    return None


def _check_safe_contents(safe_contents: memoryview, depth: int) -> str | None:
    # SafeContents ::= SEQUENCE OF SafeBag; SafeBag ::= SEQUENCE { bagId, [0] EXPLICIT bagValue,
    # attributes }. A safeContentsBag's value is itself a SafeContents, looked in as the outer one is:
    # whether a loader honours a key nested there or not, it isn't protected by the password.
    bags, _ = _expect(safe_contents, _SEQUENCE)
    while bags:
        bag, bags = _expect(bags, _SEQUENCE)
        bag_id, value = _expect(bag, _OBJECT_IDENTIFIER)
        if bag_id == OID_KEY_BAG:
            return "it holds a private key in the clear (a keyBag), not encrypted under its password"
        if bag_id != _OID_SAFE_CONTENTS_BAG:
            continue
        if depth >= _MAX_NESTING:
            return "its bags are nested too deeply to check"
        _, nested, _ = _element(value)
        reason = _check_safe_contents(nested, depth + 1)
        if reason is not None:
            return reason
    return None


def _content_info(info: memoryview) -> tuple[memoryview, memoryview]:
    # ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content OPTIONAL }: its type, and what is
    # inside [0], empty when there is none.
    content_type, rest = _expect(info, _OBJECT_IDENTIFIER)
    if not rest:
        return content_type, rest
    _, content, _ = _element(rest)
    return content_type, content


def _with_octets(encoded: memoryview, check: Callable[[memoryview], str | None]) -> str | None:
    # An OCTET STRING's contents, passed to check: in place when it is primitive, else (BER's
    # constructed form) a copy, zeroed after.
    if not encoded:
        return None
    tag, contents, _ = _element(encoded)
    if tag == _OCTET_STRING:
        return check(contents)
    if tag != _CONSTRUCTED_OCTET_STRING:
        raise _MalformedError
    pieces: list[memoryview] = []
    _collect_octets(contents, pieces, 0)
    copy = bytearray(sum(len(piece) for piece in pieces))  # its final size at once: growing one leaves copies behind
    try:
        position = 0
        for piece in pieces:
            copy[position:position + len(piece)] = piece
            position += len(piece)
        return check(memoryview(copy))
    finally:
        ArrayUtility.zero_memory(copy)


def _collect_octets(contents: memoryview, pieces: list[memoryview], depth: int) -> None:
    if depth >= _MAX_BER_DEPTH:
        raise _MalformedError
    while contents:
        tag, piece, contents = _element(contents)
        if tag == _OCTET_STRING:
            pieces.append(piece)
        elif tag == _CONSTRUCTED_OCTET_STRING:
            _collect_octets(piece, pieces, depth + 1)
        else:
            raise _MalformedError


def _expect(data: memoryview, tag: int) -> tuple[memoryview, memoryview]:
    # The contents of data's first element, which must be a tag, and what follows it.
    actual, contents, rest = _element(data)
    if actual != tag:
        raise _MalformedError
    return contents, rest


def _element(data: memoryview, depth: int = 0) -> tuple[int, memoryview, memoryview]:
    # The tag and contents of data's first element, BER or DER, and what follows it.
    if len(data) < 2 or data[0] & 0x1F == 0x1F or depth > _MAX_BER_DEPTH:
        raise _MalformedError
    tag, length, start = data[0], data[1], 2
    if length == 0x80:
        if not tag & 0x20:
            raise _MalformedError
        rest = data[start:]
        while bytes(rest[:2]) != b"\0\0":
            _, _, rest = _element(rest, depth + 1)
        return tag, data[start:len(data) - len(rest)], rest[2:]
    if length & 0x80:
        count = length & 0x7F
        if count > len(data) - start:
            raise _MalformedError
        length = int.from_bytes(data[start:start + count])
        start += count
    if length > len(data) - start:
        raise _MalformedError
    return tag, data[start:start + length], data[start + length:]
