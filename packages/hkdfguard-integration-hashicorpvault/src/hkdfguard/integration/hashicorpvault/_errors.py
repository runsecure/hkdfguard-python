"""The exceptions Vault's refusals, and answers that aren't what was expected, are reported as, and
how every Vault integration reads and describes a refusal."""

from __future__ import annotations

import http
import unicodedata
from collections.abc import Sequence
from typing import Final

from hkdfguard.abstractions import JsonReader, JsonToken, MalformedJsonError

MAX_ERROR_BODY_LENGTH: Final = 64 * 1024
"""The largest refusal body an integration reads the errors out of; one cut off there reads as not
Vault's JSON."""

MAX_DESCRIBED_ERRORS: Final = 8
"""The most of a refusal's errors a message quotes; :attr:`VaultResponseError.errors` keeps them all."""

MAX_DESCRIBED_ERROR_LENGTH: Final = 512
"""The most characters of one error a message quotes."""


def without_query(url: str) -> str:
    """``url`` without its user info, query or fragment, any of which can hold a secret: for the
    URLs exceptions keep and messages quote. Taken apart as text, so any string will do."""
    url = url.split("#", 1)[0].split("?", 1)[0]
    scheme, separator, rest = url.partition("://")
    if not separator:
        return url
    authority, slash, path = rest.partition("/")
    return f"{scheme}://{authority.rpartition('@')[2]}{slash}{path}"


class VaultRequestError(Exception):
    """Vault answered a request with a status it doesn't treat as success: 400 for a malformed
    request, 403 for a token that is invalid
    or not allowed the path, a KV 404 naming an error (no such mount), 503 while Vault is sealed, a
    redirect, and so on - the counterpart of Java's VaultRequestException and .NET's
    HttpRequestException. The secret cache, the pipeline writer and the client raise it as is. Its
    message holds the status and the errors Vault listed, never the token or a secret."""

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self._status_code = status_code

    @property
    def status_code(self) -> int:
        """The HTTP status Vault answered with."""
        return self._status_code

    @property
    def is_transient(self) -> bool:
        """Whether another attempt may be answered differently: 429 (rate limited) or a 5xx other
        than 501 (Vault answers 503 while sealed or electing a leader)."""
        return self._status_code == 429 or (self._status_code >= 500 and self._status_code != 501)


class VaultResponseError(VaultRequestError):
    """Vault answered a :class:`~hkdfguard.integration.hashicorpvault.VaultClient` request with a
    status outside 200-299 - vault-client-go's ResponseError, which lets 3xx pass; here a 3xx that
    isn't a redirect to follow or refuse is an error too. A request that gets no answer (Vault
    unreachable, say) fails with the ``OSError`` the connection raised instead."""

    def __init__(self, message: str, status_code: int, errors: list[str], raw_response_bytes: bytes | None, request_method: str,  # noqa: PLR0917 - mirrors the other ports
                 request_url: str) -> None:
        super().__init__(message, status_code)
        self._errors = tuple(errors)
        self._raw_response_bytes = raw_response_bytes
        self._request_method = request_method
        self._request_url = without_query(request_url)

    @property
    def errors(self) -> list[str]:
        """The errors Vault listed in its response; empty if it listed none, or in more than
        :data:`MAX_ERROR_BODY_LENGTH` bytes."""
        return list(self._errors)

    @property
    def raw_response_bytes(self) -> bytes | None:
        """The response body, when it held no errors to list, up to :data:`MAX_ERROR_BODY_LENGTH`
        bytes; ``None`` otherwise. Never quoted in the message, which gets logged: a body that isn't
        Vault's (a proxy's page, say) may echo the request."""
        return self._raw_response_bytes

    @property
    def request_method(self) -> str:
        """The method of the request Vault refused."""
        return self._request_method

    @property
    def request_url(self) -> str:
        """The URL of the request Vault refused, without its query or fragment, which can hold
        secrets (its token is never in a URL)."""
        return self._request_url


class VaultRedirectError(VaultRequestError):
    """Vault answered a :class:`~hkdfguard.integration.hashicorpvault.VaultClient` request with a
    redirect (301, 302 or 307) the client wouldn't follow: redirects are off
    (:attr:`~hkdfguard.integration.hashicorpvault.VaultClientOptions.follow_redirects`), it was the
    request's second, it would go from https to http, or its location couldn't be read -
    vault-client-go's RedirectError."""

    def __init__(self, status_code: int, reason: str, redirect_location: str | None, request_method: str, request_url: str) -> None:
        super().__init__(f"{status_code}: redirect error: {reason}", status_code)
        self._reason = reason
        self._redirect_location = None if redirect_location is None else without_query(redirect_location)
        self._request_method = request_method
        self._request_url = without_query(request_url)

    @property
    def reason(self) -> str:
        """Why the redirect wasn't followed."""
        return self._reason

    @property
    def redirect_location(self) -> str | None:
        """Where the redirect pointed, if that could be read, without its user info, query or
        fragment; ``None`` otherwise."""
        return self._redirect_location

    @property
    def request_method(self) -> str:
        """The method of the redirected request."""
        return self._request_method

    @property
    def request_url(self) -> str:
        """The URL of the redirected request, without its query or fragment, which can hold secrets."""
        return self._request_url


class VaultJsonError(ValueError):
    """A response Vault returned isn't the JSON a
    :class:`~hkdfguard.integration.hashicorpvault.VaultClient` method reads: malformed, or a value of
    another type where a model expects an object, a number or a date-time. Its message never quotes
    the response, which may hold a secret."""


def read_errors(body: memoryview) -> list[str] | None:
    """The errors a refusal's body lists: the elements of its top-level ``errors`` array - a string
    as its text, anything else as its JSON text - or, failing those, its ``error`` string, as
    vault-client-go reads them. Empty if the body is a JSON object listing neither; ``None`` if it
    isn't a JSON object (a proxy's HTML page, say) or ``errors`` isn't an array. A refusal holds no
    secret, so its strings may become ``str``; never use this on a body that may hold one."""
    reader = JsonReader(body)
    try:
        if not reader.read() or reader.token() is not JsonToken.START_OBJECT:
            return None

        errors: list[str] = []
        error: str | None = None
        while reader.read() and reader.token() is JsonToken.PROPERTY_NAME:
            if reader.value_text_equals("errors"):
                reader.read()
                if reader.token() is not JsonToken.START_ARRAY:
                    return None
                errors = _read_elements(reader, body)
            elif reader.value_text_equals("error"):
                reader.read()
                if reader.token() is JsonToken.STRING:
                    error = reader.get_string()
                else:
                    reader.skip()
            else:
                reader.read()
                reader.skip()

        # Anything after the object makes it not JSON.
        if reader.read():
            return None
    except MalformedJsonError:
        return None
    if not errors and error:
        return [error]
    return errors


def is_not_found(body: memoryview, *, kv_version_2: bool = False) -> bool:
    """Whether a 404's body is Vault saying there is nothing at the path: a JSON object whose
    ``errors`` is an empty array - or, with ``kv_version_2``, one with no ``errors`` whose
    ``data`` object holds a ``metadata`` object (a secret whose latest version is deleted). Anything else isn't: an
    object listing an error (no such mount), one with no ``errors`` at all (a gateway's
    ``{"message":"no Route matched"}``), or not JSON (a proxy's page). Read as missing, a gateway's
    404 for a broken route would make every secret silently absent."""
    reader = JsonReader(body)
    empty_errors = listed = metadata = False
    try:
        if not reader.read() or reader.token() is not JsonToken.START_OBJECT:
            return False
        while reader.read() and reader.token() is JsonToken.PROPERTY_NAME:
            if reader.value_text_equals("errors") or reader.value_text_equals("error"):
                is_errors = reader.value_text_equals("errors")
                reader.read()
                start = reader.bytes_consumed
                is_array = reader.token() is JsonToken.START_ARRAY
                reader.skip()
                empty = is_errors and is_array and not bytes(body[start:reader.token_start]).strip()
                empty_errors |= empty
                # errors that isn't an empty array is never Vault's "nothing here", null included.
                listed |= not empty and (is_errors or reader.token() is not JsonToken.NULL)
            elif reader.value_text_equals("data"):
                reader.read()
                metadata |= _has_object(reader, "metadata")
            else:
                reader.read()
                reader.skip()
        # Anything after the object makes it not JSON.
        if reader.read():
            return False
    except MalformedJsonError:
        return False
    return not listed and (empty_errors or (kv_version_2 and metadata))


def _has_object(reader: JsonReader, name: str) -> bool:
    # Whether the value the reader is on is an object whose member name is an object; leaves it at the value's end.
    if reader.token() is not JsonToken.START_OBJECT:
        reader.skip()
        return False
    found = False
    while reader.read() and reader.token() is JsonToken.PROPERTY_NAME:
        named = reader.value_text_equals(name)
        reader.read()
        found |= named and reader.token() is JsonToken.START_OBJECT
        reader.skip()
    return found


def _read_elements(reader: JsonReader, body: memoryview) -> list[str]:
    # The array the reader is on: a string as its text, anything else as its JSON text.
    elements: list[str] = []
    while reader.read() and reader.token() is not JsonToken.END_ARRAY:
        start = reader.token_start
        if reader.token() is JsonToken.STRING:
            elements.append(reader.get_string())
            continue
        reader.skip()
        elements.append(bytes(body[start:reader.bytes_consumed]).decode("utf-8", "replace"))
    return elements


def reason_phrase(status: int) -> str:
    """A space and the status's reason, as Go's http.StatusText gives it - ``" Not Found"`` for 404;
    empty for a status without one."""
    try:
        return " " + http.HTTPStatus(status).phrase
    except ValueError:
        return ""


def describe_status(status: int, errors: Sequence[str] | None, separator: str = "; ") -> str:
    """``"403 Forbidden: permission denied"``: the status, its reason and the errors Vault listed,
    joined by ``separator``; just the status and reason if it listed none. The server's text is
    bounded and made safe to log: at most :data:`MAX_DESCRIBED_ERRORS` errors of
    :data:`MAX_DESCRIBED_ERROR_LENGTH` characters each, control and formatting characters (CR, LF,
    ESC, bidirectional overrides) escaped as ``\\n``, ``\\x1b``, ``\\u202e``."""
    if not errors:
        return f"{status}{reason_phrase(status)}"
    quoted = [_loggable(error) for error in errors[:MAX_DESCRIBED_ERRORS]]
    more = len(errors) - len(quoted)
    detail = separator.join(quoted) + (f"{separator}and {more} more" if more else "")
    return f"{status}{reason_phrase(status)}: {detail}"


def _loggable(text: str) -> str:
    # text, cut to MAX_DESCRIBED_ERROR_LENGTH characters and its control and formatting characters escaped.
    cut = len(text) > MAX_DESCRIBED_ERROR_LENGTH
    escaped = "".join(ch.encode("unicode_escape").decode("ascii") if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"} else ch
                      for ch in text[:MAX_DESCRIBED_ERROR_LENGTH])
    return escaped[:MAX_DESCRIBED_ERROR_LENGTH] + ("..." if cut or len(escaped) > MAX_DESCRIBED_ERROR_LENGTH else "")
