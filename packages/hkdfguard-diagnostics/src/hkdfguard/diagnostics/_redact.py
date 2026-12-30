"""Removes secrets' names from a failure before it is logged or traced: see
:meth:`ComponentTelemetry.logged_error`."""

from __future__ import annotations

import base64
import contextlib
import re
import unicodedata
from collections.abc import Iterable
from typing import Final, Protocol, runtime_checkable

REDACTED_NAME: Final = "[redacted]"
"""Replaces a secret's name in a failure that is logged or traced while sensitive logging is off."""

_WHOLE_TOKEN_BELOW: Final = 3
"""The name length, in UTF-8 bytes, under which a name is replaced only as a whole token."""

_QUOTED_NAMES: Final = "_hkdfguard_quoted_names"
"""The attribute :func:`quotes_names` keeps an exception's names in."""


@runtime_checkable
class NameDeriver(Protocol):
    """A source of named values that looks a name up under others it derives from it - a secret's name
    and a key within it, say, or the name with a prefix - any of which a failure may quote in place
    of the name it was asked for."""

    def logged_names(self, name: str) -> list[str]:
        """Every name a failure looking ``name`` up could quote, for :meth:`ComponentTelemetry.logged_error`."""
        ...


def logged_names(name: str, *sources: object) -> list[str]:
    """Every name a failure looking ``name`` up in ``sources`` could quote: ``name``, and whatever each
    source that is a :class:`NameDeriver` derives from it. Pass them to :meth:`ComponentTelemetry.logged_error`."""
    names = [name]
    for source in sources:
        if isinstance(source, NameDeriver):
            names += (derived for derived in source.logged_names(name) if derived not in names)
    return names


def quotes_names[E: BaseException](error: E, *names: str) -> E:
    """Notes on ``error`` that its message quotes ``names`` - names whoever logs it can't know, such
    as a member of a secrets file - so :meth:`ComponentTelemetry.logged_error` removes them too,
    wherever ``error`` is logged on its way out. Its message is unchanged.

    :returns: ``error``
    """
    # An exception that takes no attributes keeps none.
    with contextlib.suppress(AttributeError, TypeError):
        setattr(error, _QUOTED_NAMES, (*quoted_names(error), *names))
    return error


def quoted_names(error: BaseException) -> tuple[str, ...]:
    """The names :func:`quotes_names` noted on ``error``."""
    names = getattr(error, _QUOTED_NAMES, ())
    return names if isinstance(names, tuple) else ()


class RedactedError(Exception):
    """A failure's message with the names it quoted removed, for a log record or span; never raised.

    It shows as the original's type (a subclass made with its name), but deliberately holds nothing
    else of it: no cause, context, notes or traceback, through which a handler would find the
    original message - or, in a frame's locals, the name itself."""


def redacted(error: BaseException, names: Iterable[object]) -> RedactedError:
    """A :class:`RedactedError` holding ``error``'s message without ``names``."""
    original = type(error)
    try:
        message = str(error)
    except Exception:  # an exception's own __str__ failing mustn't replace the failure being logged
        message = ""
    # Longest first, so one name inside another doesn't leave the rest of it behind.
    for name in sorted({name for name in names if isinstance(name, str) and name}, key=len, reverse=True):
        message = _redact_name(message, name)
    shown = type(original.__name__, (RedactedError,), {"__module__": original.__module__, "__qualname__": original.__qualname__})
    result: RedactedError = shown(message)
    return result


def _redact_name(message: str, name: str) -> str:
    whole_token = len(name.encode("utf-8", "surrogatepass")) < _WHOLE_TOKEN_BELOW
    for pattern in _patterns(name, escapes=any(c in message for c in "%\\&+")):
        bounded = f"(?<![A-Za-z0-9_-])(?:{pattern})(?![A-Za-z0-9_-])" if whole_token else pattern
        # re.ASCII: only ASCII letters match in either case.
        message = re.sub(bounded, lambda _match: REDACTED_NAME, message, flags=re.IGNORECASE | re.ASCII)
    return message


def _patterns(name: str, *, escapes: bool) -> list[str]:
    """Regular expressions for every way an error may quote ``name``: as written, and in Unicode's
    composed and decomposed forms; with any of its characters escaped (see :func:`_escaped`), when the
    message holds a character an escape starts with; and whole, in base64 or hexadecimal."""
    forms = list(dict.fromkeys((name, unicodedata.normalize("NFC", name), unicodedata.normalize("NFD", name))))
    patterns = ["".join(_escaped(match) for match in _RUNS.findall(form)) if escapes else re.escape(form) for form in forms]
    data = name.encode("utf-8", "surrogatepass")
    if len(data) >= _WHOLE_TOKEN_BELOW:
        # Without its padding, which an encoder may leave out; "=" left behind says nothing.
        encoded = base64.b64encode(data).rstrip(b"=").decode("ascii")
        patterns += [re.escape(encoded), re.escape(encoded.replace("+", "-").replace("/", "_")), data.hex()]
    return patterns


_RUNS: Final = re.compile(r"\\+|[\ud800-\udbff][\udc00-\udfff]|.", re.DOTALL)
"""A name's units: a run of backslashes, a surrogate pair held as two code points, or one character."""

_SHORT_ESCAPES: Final = {"\0": "0", "\a": "a", "\b": "b", "\t": "t", "\n": "n", "\v": "v", "\f": "f", "\r": "r"}
_BACKSLASHES: Final = r"\\{1,8}"
"""Those before an escape: one, or doubled up to three times. Bounded, as is each repetition here, so the time a
message takes grows only with its length."""


def _escaped(unit: str) -> str:
    """A regular expression for one of a name's units however it is written: as it is; percent-encoded
    (a URL), up to five times over; behind backslashes, as JSON, Python, Go, C, Rust and
    JavaScript write it (``\\/``, ``\\n``, ``\\u002f``, ``\\u{2f}``, ``\\U0000002f``, ``\\x2f``,
    ``\\057``), the backslashes doubled again when that is quoted in turn; and as an HTML or XML
    character reference. Which characters an encoder escapes is its choice, so each is allowed for
    every one: a mixture is matched too."""
    if unit[0] == "\\":
        # As many, or doubled once or twice. A long run gives none back to what follows, which would be tried at each length.
        count = len(unit)
        return rf"(?:\\{{{count},{4 * count}}}{'' if count < _WHOLE_TOKEN_BELOW else '+'}|(?:{_coded(unit[0])}){{{count}}})"
    if len(unit) == 2:
        unit = unit.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    raw = re.escape(unit) if unit.isalnum() or unit == "%" else rf"\\{{0,8}}{re.escape(unit)}"
    # The other case of an ASCII letter has a code of its own.
    cases = dict.fromkeys((unit, unit.lower(), unit.upper())) if unit.isascii() else (unit,)
    return "(?:" + "|".join((raw, *(_coded(c) for c in cases))) + ")"


def _coded(c: str) -> str:
    code = ord(c)
    lone_surrogate = 0xD800 <= code <= 0xDFFF
    data = c.encode("utf-8", "surrogatepass")
    units = c.encode("utf-16-be", "surrogatepass")
    ways = [
        "".join(f"%(?:25){{0,4}}{b:02x}" for b in data),
        "".join(rf"{_BACKSLASHES}u{units[i]:02x}{units[i + 1]:02x}" for i in range(0, len(units), 2)),
        rf"{_BACKSLASHES}u\{{0*{code:x}\}}", rf"{_BACKSLASHES}U{code:08x}",
        "".join(rf"{_BACKSLASHES}x{b:02x}" for b in data), "".join(rf"{_BACKSLASHES}{b:03o}" for b in data),
        f"&(?:amp;)*#(?:0*{code}|x0*{code:x});",
    ]
    if code <= 0xFF:
        ways.append(rf"{_BACKSLASHES}x{code:02x}")
    if c in _SHORT_ESCAPES:
        ways.append(rf"{_BACKSLASHES}{_SHORT_ESCAPES[c]}")
    if c == " ":
        ways.append(r"\+")
    if lone_surrogate:
        ways += ["\ufffd", r"\?", "%(?:25){0,4}3f"]  # what an encoder that can't write it puts instead
    if (reference := _HTML_REFERENCES.get(c)) is not None:
        ways.append(f"&(?:amp;)*{reference};")
    return "|".join(ways)


_HTML_REFERENCES: Final = {"&": "amp", "<": "lt", ">": "gt", '"': "quot", "'": "apos"}
