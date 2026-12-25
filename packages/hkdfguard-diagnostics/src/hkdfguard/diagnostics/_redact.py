"""Removes secrets' names from a failure before it is logged or traced: see
:meth:`ComponentTelemetry.logged_error`."""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Callable, Iterable
from typing import Final, Protocol, runtime_checkable
from urllib.parse import quote, quote_plus

REDACTED_NAME: Final = "[redacted]"
"""Replaces a secret's name in a failure that is logged or traced while sensitive logging is off."""

_WHOLE_TOKEN_BELOW: Final = 3
"""The name length, in UTF-8 bytes, under which a name is replaced only as a whole token."""

_QUOTED_NAMES: Final = "_hkdfguard_quoted_names"
"""The attribute :func:`quotes_names` keeps an exception's names in."""

_JSON_SHORT_ESCAPES: Final = {"\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_GO_SHORT_ESCAPES: Final = {**_JSON_SHORT_ESCAPES, "\a": "\\a", "\v": "\\v", '"': '\\"', "\\": "\\\\"}
_HTML_ESCAPES: Final = str.maketrans({c: f"\\u{ord(c):04x}" for c in "<>&\u2028\u2029"})
_LINE_ESCAPES: Final = str.maketrans({c: f"\\u{ord(c):04x}" for c in "\u2028\u2029"})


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
    for spelling in _spellings(name):
        pattern = re.escape(spelling)
        if whole_token:
            pattern = f"(?<![A-Za-z0-9_-]){pattern}(?![A-Za-z0-9_-])"
        # re.ASCII: only ASCII letters match in either case.
        message = re.sub(pattern, lambda _match: REDACTED_NAME, message, flags=re.IGNORECASE | re.ASCII)
    return message


def _spellings(name: str) -> list[str]:
    """``name`` as written, then every other way an error may quote it, longest first: URL path- and
    query-escaped (a request URL); as Python's repr and ascii quote it, and Go's %q and %+q (Vault is
    written in Go); and as JSON encoders write it inside a string - with and without HTML escaping,
    ``/`` escaped as ``\\/``, and every non-alphanumeric or non-ASCII character as a ``\\uXXXX``
    escape. Each is the text between the quotes."""
    text = json.dumps(name, ensure_ascii=False)[1:-1]
    json_forms = [text, text.translate(_LINE_ESCAPES), text.translate(_HTML_ESCAPES), json.dumps(name)[1:-1], _unicode_escaped(name)]
    forms = [
        # What each encoder leaves unescaped: Go's PathEscape, Python's quote, and everything escaped.
        quote(name, safe="$&+=:@", errors="replace"), quote(name, safe="/", errors="replace"), quote(name, safe="", errors="replace"),
        quote_plus(name, errors="replace"),
        repr(name)[1:-1], ascii(name)[1:-1],
        # As repr escapes it within longer text that holds both quotes.
        repr("'\"" + name)[4:-1], ascii("'\"" + name)[4:-1],
        _go_quoted(name, str.isprintable), _go_quoted(name, lambda c: " " <= c <= "~"),
        *json_forms, *(form.replace("/", "\\/") for form in json_forms),
    ]
    return [name, *sorted({form for form in forms if form and form != name}, key=len, reverse=True)]


def _go_quoted(name: str, printable: Callable[[str], bool]) -> str:
    # name as strconv.Quote writes it between the quotes; as QuoteToASCII, when only ASCII is printable.
    out: list[str] = []
    for c in name:
        code = ord(c)
        if (short := _GO_SHORT_ESCAPES.get(c)) is not None:
            out.append(short)
        elif printable(c):
            out.append(c)
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return "".join(out)


def _unicode_escaped(name: str) -> str:
    # Every character but an ASCII letter or digit as a JSON \uXXXX escape of each UTF-16 unit.
    out: list[str] = []
    for c in name:
        if c.isascii() and c.isalnum():
            out.append(c)
        else:
            units = c.encode("utf-16-be", "surrogatepass")
            out += (f"\\u{units[i]:02x}{units[i + 1]:02x}" for i in range(0, len(units), 2))
    return "".join(out)
