from __future__ import annotations

import base64
import os

import pytest
from hkdfguard.abstractions import AeadValue


def _value(plaintext_length: int) -> bytes:
    return base64.b64encode(os.urandom(plaintext_length + AeadValue.OVERHEAD))


def test_the_value_length_is_four_thirds_of_the_sealed_message_rounded_up() -> None:
    assert AeadValue.get_length(0) == AeadValue.MIN_LENGTH == 40
    for n in range(200):
        assert AeadValue.get_length(n) == 4 * ((n + 30) // 3) == len(_value(n))
    with pytest.raises(ValueError, match="negative"):
        AeadValue.get_length(-1)


def test_the_plaintext_bound_is_exact_without_padding_and_at_most_two_over_with_it() -> None:
    for n in range(200):
        bound = AeadValue.get_max_plaintext_length(AeadValue.get_length(n))
        assert n <= bound <= n + 2
        if (n + AeadValue.OVERHEAD) % 3 == 0:
            assert bound == n
    assert AeadValue.get_max_plaintext_length(0) == 0
    assert AeadValue.get_max_plaintext_length(39) == 0


@pytest.mark.parametrize("n", [0, 1, 2, 3, 31, 100, 3000])
def test_a_value_round_trips_through_encode_and_try_decode(n: int) -> None:
    sealed = os.urandom(n + AeadValue.OVERHEAD)
    value = bytearray(AeadValue.get_length(n))
    assert AeadValue.encode(sealed, value) == len(value)
    assert bytes(value) == base64.b64encode(sealed)
    assert AeadValue.is_canonical(value)
    assert AeadValue.is_canonical(value.decode("ascii"))

    decoded = bytearray(len(value) // 4 * 3)
    assert AeadValue.try_decode(value, decoded) == len(sealed)
    assert decoded[: len(sealed)] == sealed


def test_encode_refuses_a_message_shorter_than_the_nonce_and_tag_or_a_small_buffer() -> None:
    with pytest.raises(ValueError, match="nonce and the tag"):
        AeadValue.encode(bytes(AeadValue.OVERHEAD - 1), bytearray(64))
    with pytest.raises(ValueError, match="too small"):
        AeadValue.encode(bytes(AeadValue.OVERHEAD), bytearray(39))


def test_try_decode_refuses_a_small_destination() -> None:
    with pytest.raises(ValueError, match="too small"):
        AeadValue.try_decode(_value(3), bytearray(10))


def _noncanonical() -> dict[str, bytes]:
    one_pad = base64.b64encode(bytes([0xFB, 0xFF, 0xBF]) * 10)  # 30 bytes: no padding, "+/+/..."
    with_two = _value(1)  # 29 bytes: ends "x="
    double = _value(3)  # 31 bytes: ends "=="
    assert double.endswith(b"==") and with_two.endswith(b"=") and not with_two.endswith(b"==")
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    x = alphabet.index(with_two[-2:-1])
    c = alphabet.index(double[-3:-2])
    return {
        "enc-prefix": b"enc::v1::" + one_pad,
        "unpadded": double.rstrip(b"="),
        "url-safe-alphabet": one_pad.replace(b"+", b"-").replace(b"/", b"_"),
        "embedded-newline": one_pad[:20] + b"\n" + one_pad[21:],
        "trailing-newline": one_pad + b"\n",
        "leading-space": b" " + one_pad[1:],
        "too-short": base64.b64encode(bytes(27)),
        "not-a-multiple-of-four": one_pad[:-1],
        "pad-in-the-middle": one_pad[:20] + b"=" + one_pad[21:],
        "one-pad-nonzero-bits": with_two[:-2] + alphabet[x | 0x01 : (x | 0x01) + 1] + b"=",
        "two-pad-nonzero-bits": double[:-3] + alphabet[c | 0x01 : (c | 0x01) + 1] + b"==",
        "nul": one_pad[:-1] + b"\x00",
        "three-pads": one_pad[:-3] + b"===",
    }


@pytest.mark.parametrize(("name", "value"), list(_noncanonical().items()))
def test_a_noncanonical_value_is_refused_before_anything_is_written(name: str, value: bytes) -> None:
    assert not AeadValue.is_canonical(value), name
    destination = bytearray(b"\xaa" * (len(value) // 4 * 3 + 3))
    assert AeadValue.try_decode(value, destination) is None
    assert destination == bytearray(b"\xaa" * len(destination))
    assert not AeadValue.is_canonical(value.decode("latin-1"))


def test_a_value_with_a_non_ascii_character_is_not_canonical() -> None:
    assert not AeadValue.is_canonical(_value(2).decode("ascii")[:-1] + "é")
