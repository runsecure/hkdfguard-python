"""The Vault client: a port of vault-client-go."""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import dataclasses
import http.client
import importlib.metadata
import logging
import platform
import socket
import threading
import time
from collections.abc import Buffer, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from types import TracebackType
from typing import Any, ClassVar, Final, Protocol, Self, overload
from urllib.parse import unquote, urljoin, urlsplit

from hkdfguard.abstractions import ArrayUtility, DataProtector
from hkdfguard.diagnostics import REDACTED_NAME, HkdfGuardTelemetry
from hkdfguard.integration.hashicorpvault._connection import check_secret_path_after_mount, check_secrets_mount_path, is_loopback, parse_address
from hkdfguard.integration.hashicorpvault._duration import format_go_duration
from hkdfguard.integration.hashicorpvault._errors import (
    MAX_ERROR_BODY_LENGTH,
    VaultJsonError,
    VaultRedirectError,
    VaultRequestError,
    VaultResponseError,
    reason_phrase,
    without_query,
)
from hkdfguard.integration.hashicorpvault._generated import VaultApis
from hkdfguard.integration.hashicorpvault._http import (
    NAMESPACE_HEADER,
    REQUEST_HEADER,
    Abandon,
    DeadlineBody,
    VaultConnector,
    decrypt_token,
    put_token,
    read_body,
    set_remaining,
)
from hkdfguard.integration.hashicorpvault._json import JsonValue, JsonWriter, SecureBuffer
from hkdfguard.integration.hashicorpvault._log import DEFAULT_LOGGER, EVENT_ID_KEY, EVENT_NAME_KEY
from hkdfguard.integration.hashicorpvault._options import (
    VaultClientOptions,
    VaultRequest,
    VaultRequestCallback,
    VaultRequestOptions,
    VaultResponseCallback,
    check_mfa_credentials,
    copy_headers,
    is_valid_namespace,
    merge_headers,
)
from hkdfguard.integration.hashicorpvault._replication import INDEX_HEADER, ReplicationForwardingMode, ReplicationStateCache
from hkdfguard.integration.hashicorpvault._response import (
    VaultRawResponse,
    VaultResponse,
    find_data_ids,
    is_token_lookup,
    read_response,
    redact_ids_equal_to,
    response_error,
)
from hkdfguard.integration.hashicorpvault._retry import default_retry_policy, linear_jitter_backoff
from hkdfguard.integration.hashicorpvault._tls import check_tls_options, client_context
from hkdfguard.integration.hashicorpvault._token_provider import StaticVaultToken, VaultTokenProvider

_HEALTH_PATH: Final = "/v1/sys/health"
_DEFAULT_LOGGER: Final = DEFAULT_LOGGER
_ABANDONED: Final = "The Vault request was abandoned: the task awaiting it was cancelled."
_UNRESERVED: Final = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")

type Query = builtins.list[tuple[str, str]]
type JsonDict = dict[str, JsonValue]


class _Readable(Protocol):
    def readinto(self, buffer: memoryview, /) -> int | None: ...


def _user_agent(version: str, os_name: str, architecture: str, runtime: str) -> str:
    # library/version (OS; architecture; runtime), as vault-client-go's - only what a header can carry.
    agent = f"hkdfguard-integration-hashicorpvault/{version or '0.0.0'} ({os_name.strip()}; {architecture}; Python {runtime})"
    return "".join(c if " " <= c <= "~" else " " for c in agent)


def _version() -> str:
    try:
        return importlib.metadata.version("hkdfguard-integration-hashicorpvault")
    except importlib.metadata.PackageNotFoundError:
        return ""


USER_AGENT: Final = _user_agent(_version(), f"{platform.system()} {platform.release()}", platform.machine(), platform.python_version())
"""The User-Agent every request carries."""


@dataclass(frozen=True, slots=True)
class _Modifiers:
    # The headers and callbacks a client adds to every request. Immutable: the client swaps in a new
    # one when a setting changes, so a request in flight keeps the settings it started with.
    token: VaultTokenProvider | None = None
    namespace: str | None = None
    mfa_credentials: tuple[str, ...] = ()
    response_wrapping_ttl: timedelta = timedelta(0)
    replication_forwarding_mode: ReplicationForwardingMode = ReplicationForwardingMode.NONE
    custom_headers: Mapping[str, tuple[str, ...]] = dataclasses.field(default_factory=dict)
    request_callbacks: tuple[VaultRequestCallback, ...] = ()
    response_callbacks: tuple[VaultResponseCallback, ...] = ()

    def merge(self, options: VaultRequestOptions | None) -> _Modifiers:
        # These with options' over them: options' single values win, its sequences are appended, and
        # its headers replace these headers of the same name.
        if options is None:
            return self
        if not isinstance(options, VaultRequestOptions):
            raise TypeError("options must be VaultRequestOptions.")
        ns = options.namespace
        if ns and not is_valid_namespace(ns):
            raise ValueError(f"The namespace '{ns}' contains non-printable characters.")
        check_mfa_credentials(options.mfa_credentials)
        headers = copy_headers(options.custom_headers)
        ttl = options.response_wrapping_ttl
        if ttl is not None and ttl < timedelta(0):
            raise ValueError(f"The wrapping TTL must not be negative; it is {ttl}.")
        return _Modifiers(
            options.token if options.token is not None else self.token,
            ns or self.namespace,
            self.mfa_credentials + tuple(options.mfa_credentials),
            ttl if ttl else self.response_wrapping_ttl,
            options.replication_forwarding_mode if options.replication_forwarding_mode is not ReplicationForwardingMode.NONE
            else self.replication_forwarding_mode,
            merge_headers(self.custom_headers, headers) if headers else self.custom_headers,
            self.request_callbacks + tuple(options.request_callbacks),
            self.response_callbacks + tuple(options.response_callbacks))


class _DeadlineExceededError(Exception):
    # The request's deadline passed: it fails with a TimeoutError naming it.
    pass


@dataclass(slots=True)
class _Target:
    # Where a request goes: scheme, host and port, and the path with its query.
    https: bool
    host: str
    port: int | None
    path: str

    @property
    def url(self) -> str:
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        return f"{'https' if self.https else 'http'}://{netloc}{'' if self.port is None else f':{self.port}'}{self.path}"


@dataclass(slots=True)
class _Sent:
    request: VaultRequest
    connection: http.client.HTTPConnection
    response: http.client.HTTPResponse
    # Taken before the response is read: http.client drops the connection's once one that closes it is.
    sock: socket.socket
    # The token it was sent with, protected; None for none.
    protected_token: str | None = None


_NOT_TAKEN_UP: Final = frozenset({412, 429})
"""Answers meaning Vault turned a request away before acting on it: a replication state it hadn't
reached yet, and a rate limit."""


class VaultClient(VaultApis):
    """A HashiCorp Vault client: a port of vault-client-go. The generic :meth:`read`, :meth:`write`,
    :meth:`list` and :meth:`delete` reach any path; the methods generated from Vault's OpenAPI spec
    reach the endpoints generator.json names, typed, grouped as :attr:`auth`, :attr:`secrets` and
    :attr:`system`.

    Tokens are held only protected - encrypted by the client's token protector, a protector on a key
    ring (``key_ring.create_protector(TOKEN_PURPOSE)``) - and supplied by a
    :class:`VaultTokenProvider`. A token is decrypted only as a request is sent, into a bytearray
    zeroed once http.client has copied it into the request. A token Vault returns (a login's, a
    wrapping token) is protected as the response is read, a ``str`` only for the protector's call.
    Request and response bodies are held in bytearrays that are zeroed after use; what a generated
    model holds, though, is ordinary ``str``.

    Defaults are stricter than vault-client-go's: Vault's address must be https except on loopback,
    and redirects - which would carry the token wherever they point - fail with
    :class:`VaultRedirectError` unless :attr:`VaultClientOptions.follow_redirects` is set. Failures
    are retried as vault-client-go retries them (:class:`VaultRetryOptions`).

    Every method blocks the calling thread until Vault answers; each has an ``_async`` counterpart
    that runs the request on a thread of its own, so the event loop isn't blocked, and abandons it -
    shutting its connection down - if the awaiting task is cancelled. A request fails with
    :class:`VaultResponseError` when Vault refuses it, with :class:`VaultRedirectError` for a
    redirect it won't follow, with the ``OSError`` (or ``http.client.HTTPException``) the connection
    raised when Vault can't be reached, with ``TimeoutError`` when it outlives
    :attr:`VaultClientOptions.request_timeout`, and with :class:`VaultJsonError` when the answer isn't
    the JSON expected.

    Thread-safe. Settings changed with the set and clear methods apply to requests started
    afterwards. Each attempt opens a connection of its own, closed once it is answered.
    """

    TOKEN_PURPOSE: ClassVar[str] = "HkdfGuard.Integration.HashiCorpVault.Token"  # noqa: S105 - a protector name
    """The purpose to create the token protector with - ``key_ring.create_protector(TOKEN_PURPOSE)`` -
    so a token protected for the client can't be decrypted as anything else, nor anything else as it."""

    MAX_RESPONSE_LENGTH: ClassVar[int] = 32 * 1024 * 1024
    """The largest response body read, in bytes - Vault's own default limit on a request
    (max_request_size) - so a server or proxy answering without end can't exhaust memory. A larger
    response fails with :class:`VaultJsonError`, having read no more than one byte past it;
    :meth:`read_raw` streams a body without this limit. Of a refusal, at most 64 KiB is read."""

    def __init__(self, token_protector: DataProtector, options: VaultClientOptions | None = None, logger: logging.Logger | None = None) -> None:
        """:param token_protector: protects and decrypts tokens: a protector on the key ring,
            ``key_ring.create_protector(TOKEN_PURPOSE)``. Every token the client is given must be
            protected by it.
        :param options: how to reach Vault; ``None`` for the defaults (https://127.0.0.1:8200)
        :param logger: where retries and followed redirects are logged (paths only, never a query);
            ``None`` for the ``hkdfguard.integration.hashicorpvault`` logger
        :raises TypeError: ``token_protector`` is ``None``, or an option is of the wrong type
        :raises ValueError: the address isn't https (or http on loopback, or with
            allow_unencrypted_http; never with require_https), or holds credentials, a query or a fragment; the namespace can't
            be sent; the request timeout or a retry wait is negative; both ``ssl_context`` and
            ``tls`` are given; or a certificate can't be read
        """
        if token_protector is None:
            raise TypeError("token_protector must not be None.")
        if options is None:
            options = VaultClientOptions()
        if not isinstance(options, VaultClientOptions):
            raise TypeError("options must be VaultClientOptions.")
        if not isinstance(options.require_https, bool):
            raise TypeError("require_https must be a bool.")
        if options.require_https and options.allow_unencrypted_http:
            raise ValueError("require_https and allow_unencrypted_http can't both be set.")
        self._https, self._host, self._port, self._prefix = parse_address(
            options.address, allow_unencrypted_http=bool(options.allow_unencrypted_http), require_https=options.require_https)
        if not isinstance(options.request_timeout, timedelta) or options.request_timeout < timedelta(0):
            raise ValueError(f"The request timeout must not be negative; it is {options.request_timeout}.")
        if options.retry.retry_wait_min < timedelta(0) or options.retry.retry_wait_max < timedelta(0):
            raise ValueError("The retry waits must not be negative.")
        ns = options.namespace
        if ns and not is_valid_namespace(ns):
            raise ValueError(f"The namespace '{ns}' contains non-printable characters.")
        check_tls_options(options.ssl_context, options.tls)
        if isinstance(options.redirect_hosts, str) or not all(isinstance(h, str) and h.strip() for h in options.redirect_hosts):
            raise TypeError("redirect_hosts must be a sequence of host names.")
        # Listed hosts on any port; Vault's own host only on its own port, where another service may listen.
        self._redirect_hosts = frozenset(h.strip().strip("[]").lower() for h in options.redirect_hosts)
        # The TLS settings read once, here: a certificate that can't be read fails the constructor.
        self._logger = logger if logger is not None else _DEFAULT_LOGGER
        self._connector = VaultConnector(self._https, self._host, self._port, options.request_timeout, options.ssl_context, options.tls,
                                         logger=self._logger, allow_unencrypted_http=bool(options.allow_unencrypted_http))

        self._options = options
        self._token_protector = token_protector
        self._closed = [False]
        self._owner = True
        retry = options.retry
        self._check_retry = retry.check_retry if retry.check_retry is not None else default_retry_policy
        self._backoff = retry.backoff if retry.backoff is not None else linear_jitter_backoff
        self._replication_states = ReplicationStateCache() if options.enforce_read_your_writes_consistency else None
        self._modifiers_lock = threading.Lock()
        self._modifiers = _Modifiers(options.token, ns or None)

    @property
    def options(self) -> VaultClientOptions:
        """The options the client was created with."""
        return self._options

    def copy(self) -> VaultClient:
        """A client with this one's options, settings (token, namespace, headers, callbacks...) and
        replication states, which then change independently. Closing it does nothing, and it can't
        be used once this client is closed."""
        copied = object.__new__(VaultClient)
        copied.__dict__.update(self.__dict__)
        copied._owner = False
        copied._modifiers_lock = threading.Lock()
        copied._replication_states = None if self._replication_states is None else self._replication_states.copy()
        return copied

    def close(self) -> None:
        """Closes the client: a request started afterwards fails with ``RuntimeError``. A copy's
        close does nothing."""
        if self._owner:
            self._closed[0] = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()

    # --- Settings ----------------------------------------------------------------------------

    def protect_token(self, token: str) -> StaticVaultToken:
        """``token``, protected by the client's token protector: for :meth:`set_token` or
        :attr:`VaultRequestOptions.token`. A ``str`` can't be erased: keep no other reference to it.
        It is protected once, under the ring's current key: with a ring that retires keys, call
        :meth:`StaticVaultToken.keep_current` on the result, or it stops decrypting when that key
        retires.

        :raises ValueError: ``token`` is empty, or isn't printable ASCII without spaces
        """
        return StaticVaultToken.protect(self._token_protector, token)

    def set_token(self, token: VaultTokenProvider | str) -> None:
        """Makes every later request with ``token`` - protected first if it is a ``str`` (see
        :meth:`protect_token`, for one that must outlive the ring's current key) - unless the request sets its own; see
        https://developer.hashicorp.com/vault/docs/concepts/tokens."""
        if token is None:
            raise TypeError("token must not be None.")
        provider = self.protect_token(token) if isinstance(token, str) else token
        if not isinstance(provider, VaultTokenProvider):
            raise TypeError("token must be a VaultTokenProvider or a str.")
        self._update(token=provider)

    def clear_token(self) -> None:
        """Makes later requests without a token, unless they set their own."""
        self._update(token=None)

    def set_namespace(self, ns: str) -> None:
        """Makes every later request in ``ns``, unless the request sets its own; empty for none. See
        https://developer.hashicorp.com/vault/docs/enterprise/namespaces.

        :raises ValueError: ``ns`` contains non-printable characters
        """
        if not isinstance(ns, str):
            raise TypeError("ns must be a str.")
        if ns and not is_valid_namespace(ns):
            raise ValueError(f"The namespace '{ns}' contains non-printable characters.")
        self._update(namespace=ns or None)

    def clear_namespace(self) -> None:
        """Makes later requests in no namespace, unless they set their own."""
        self._update(namespace=None)

    def set_mfa_credentials(self, *credentials: str) -> None:
        """Sends ``credentials`` (X-Vault-MFA) with every later request; see
        https://developer.hashicorp.com/vault/docs/auth/login-mfa.

        :raises ValueError: a credential is empty or not printable ASCII
        """
        check_mfa_credentials(credentials)
        self._update(mfa_credentials=tuple(credentials))

    def clear_mfa_credentials(self) -> None:
        """Stops sending MFA credentials."""
        self._update(mfa_credentials=())

    def set_response_wrapping(self, ttl: timedelta) -> None:
        """Asks Vault to wrap every later response for ``ttl`` (X-Vault-Wrap-TTL); zero to stop. See
        https://developer.hashicorp.com/vault/docs/concepts/response-wrapping.

        :raises ValueError: ``ttl`` is negative
        """
        if not isinstance(ttl, timedelta):
            raise TypeError("ttl must be a timedelta.")
        if ttl < timedelta(0):
            raise ValueError(f"The wrapping TTL must not be negative; it is {ttl}.")
        self._update(response_wrapping_ttl=ttl)

    def clear_response_wrapping(self) -> None:
        """Stops asking Vault to wrap responses."""
        self._update(response_wrapping_ttl=timedelta(0))

    def set_custom_headers(self, headers: Mapping[str, Sequence[str]]) -> None:
        """Adds ``headers`` to every later request, replacing those set before; names starting
        X-Vault- are refused.

        :raises ValueError: a header has no name, is named X-Vault-*, or can't be sent
        """
        if headers is None:
            raise TypeError("headers must not be None.")
        self._update(custom_headers=copy_headers(headers))

    def clear_custom_headers(self) -> None:
        """Stops adding custom headers."""
        self._update(custom_headers={})

    def set_request_callbacks(self, *callbacks: VaultRequestCallback) -> None:
        """Calls ``callbacks`` with each attempt's request before it's sent (without its token),
        replacing those set before."""
        self._update(request_callbacks=tuple(callbacks))

    def clear_request_callbacks(self) -> None:
        """Stops calling request callbacks."""
        self._update(request_callbacks=())

    def set_response_callbacks(self, *callbacks: VaultResponseCallback) -> None:
        """Calls ``callbacks`` once Vault has answered each request, replacing those set before."""
        self._update(response_callbacks=tuple(callbacks))

    def clear_response_callbacks(self) -> None:
        """Stops calling response callbacks."""
        self._update(response_callbacks=())

    def set_replication_forwarding_mode(self, mode: ReplicationForwardingMode) -> None:
        """Sends a forwarding header with every later request (Vault Enterprise): X-Vault-Forward for
        ALWAYS, X-Vault-Inconsistent for INCONSISTENT, none for NONE."""
        if not isinstance(mode, ReplicationForwardingMode):
            raise TypeError("mode must be a ReplicationForwardingMode.")
        self._update(replication_forwarding_mode=mode)

    def clear_replication_forwarding_mode(self) -> None:
        """Stops sending a forwarding header."""
        self._update(replication_forwarding_mode=ReplicationForwardingMode.NONE)

    @staticmethod
    def is_error_status(error: BaseException | None, status: int) -> bool:
        """Whether ``error`` - or the first :class:`VaultRequestError` among its causes - is Vault
        answering with ``status``."""
        while error is not None:
            if isinstance(error, VaultRequestError):
                return error.status_code == status
            error = error.__cause__ or error.__context__
        return False

    # --- Generic requests ----------------------------------------------------------------------

    def read(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Reads the value at ``path`` (GET /v1/path).

        :param path: the path under /v1/, with or without that prefix. Sent as it is, so it is yours
            to build: every generic request refuses one holding ``?`` or ``#`` (query parameters go
            in ``options``) or a ``.`` or ``..`` segment
        :param options: Settings for this request; ``None`` for none.
        :returns: Vault's response; ``None`` if it has no body
        :raises ValueError: ``path`` holds ``?``, ``#``, or a ``.`` or ``..`` segment
        """
        return send(self, "GET", v1_path(_require_str(path, "path")), None, query_parameters(options), options, JsonValue.read_json_dict)

    async def read_async(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`read` without blocking the event loop."""
        return await send_async(self, "GET", v1_path(_require_str(path, "path")), None, query_parameters(options), options,
                                JsonValue.read_json_dict)

    def read_raw(self, path: str, options: VaultRequestOptions | None = None) -> VaultRawResponse:
        """Reads ``path`` (GET /v1/path) and returns Vault's response as it is: not parsed, not
        checked for an error status, and its body not bound by
        :attr:`VaultClientOptions.request_timeout` - for a large or streamed body. Close it once read.
        Nothing in it is protected or redacted: a login's token, or the one a token lookup returns, is
        there as Vault sent it."""
        work = self._raw(v1_path(_require_str(path, "path")), options)
        return work(_abandon())

    async def read_raw_async(self, path: str, options: VaultRequestOptions | None = None) -> VaultRawResponse:
        """:meth:`read_raw` without blocking the event loop while Vault answers."""
        return await _run_async(self._raw(v1_path(_require_str(path, "path")), options), VaultRawResponse.close)

    def write(self, path: str, body: Mapping[str, object], options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Writes ``body``, as a JSON object, to ``path`` (POST /v1/path). Its values are written as
        :meth:`JsonWriter.value` writes them."""
        return send(self, "POST", v1_path(_require_str(path, "path")), _require_body(body), query_parameters(options), options,
                    JsonValue.read_json_dict)

    async def write_async(self, path: str, body: Mapping[str, object], options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`write` without blocking the event loop."""
        return await send_async(self, "POST", v1_path(_require_str(path, "path")), _require_body(body), query_parameters(options), options,
                                JsonValue.read_json_dict)

    def write_from_bytes(self, path: str, body: Buffer, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Writes ``body`` as it is to ``path`` (POST /v1/path). It is sent from the buffer itself,
        every attempt: leave it unchanged until this returns, then clear it if it holds a secret."""
        return self._bytes(path, body, options)(_abandon())

    async def write_from_bytes_async(self, path: str, body: Buffer, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`write_from_bytes` without blocking the event loop."""
        return await _run_async(self._bytes(path, body, options))

    def write_from_stream(self, path: str, body: _Readable, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Writes what ``body`` (a binary stream) holds to ``path`` (POST /v1/path). It's read whole
        first - into a bytearray zeroed afterwards - so a retry can send it again. ``body`` isn't closed."""
        return self._stream(path, body, options)(_abandon())

    async def write_from_stream_async(self, path: str, body: _Readable, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`write_from_stream` without blocking the event loop."""
        return await _run_async(self._stream(path, body, options))

    def list(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Lists the keys at ``path`` (GET /v1/path?list=true)."""
        query = query_parameters(options)
        query.append(("list", "true"))
        return send(self, "GET", v1_path(_require_str(path, "path")), None, query, options, JsonValue.read_json_dict)

    async def list_async(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`list` without blocking the event loop."""
        query = query_parameters(options)
        query.append(("list", "true"))
        return await send_async(self, "GET", v1_path(_require_str(path, "path")), None, query, options, JsonValue.read_json_dict)

    def delete(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """Deletes the value at ``path`` (DELETE /v1/path)."""
        return send(self, "DELETE", v1_path(_require_str(path, "path")), None, query_parameters(options), options, JsonValue.read_json_dict)

    async def delete_async(self, path: str, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None:
        """:meth:`delete` without blocking the event loop."""
        return await send_async(self, "DELETE", v1_path(_require_str(path, "path")), None, query_parameters(options), options,
                                JsonValue.read_json_dict)

    @overload
    def unwrap(self, wrapping_token: VaultTokenProvider, *, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None: ...

    @overload
    def unwrap[T](self, wrapping_token: VaultTokenProvider, reader: Callable[[JsonValue], T | None],
                  options: VaultRequestOptions | None = None) -> VaultResponse[T] | None: ...

    def unwrap(self, wrapping_token: VaultTokenProvider, reader: Callable[[JsonValue], object] = JsonValue.read_json_dict,
               options: VaultRequestOptions | None = None) -> VaultResponse[Any] | None:
        """The response ``wrapping_token`` wraps (PUT /v1/sys/wrapping/unwrap, made with that
        token), its data read with ``reader`` - the ``from_json`` of the model the wrapped method
        returns, e.g. ``KvV2ReadResponse.from_json``; JSON values by default. See
        https://developer.hashicorp.com/vault/docs/concepts/response-wrapping.

        :param wrapping_token: the wrapping token - :attr:`VaultResponseWrapInfo.token`, or one
            protected with :meth:`protect_token`
        :param reader: reads the unwrapped response's data; :meth:`JsonValue.read_json_dict` by default
        :param options: Settings for this request; ``None`` for none. Its ``token`` is replaced by
            ``wrapping_token``.
        :raises VaultResponseError: Vault refuses the token: unknown, expired or already used
        """
        return send(self, "PUT", "/v1/sys/wrapping/unwrap", None, None, _with_token(wrapping_token, options), reader)

    @overload
    async def unwrap_async(self, wrapping_token: VaultTokenProvider, *, options: VaultRequestOptions | None = None) -> VaultResponse[JsonDict] | None: ...

    @overload
    async def unwrap_async[T](self, wrapping_token: VaultTokenProvider, reader: Callable[[JsonValue], T | None],
                              options: VaultRequestOptions | None = None) -> VaultResponse[T] | None: ...

    async def unwrap_async(self, wrapping_token: VaultTokenProvider, reader: Callable[[JsonValue], object] = JsonValue.read_json_dict,
                           options: VaultRequestOptions | None = None) -> VaultResponse[Any] | None:
        """:meth:`unwrap` without blocking the event loop."""
        return await send_async(self, "PUT", "/v1/sys/wrapping/unwrap", None, None, _with_token(wrapping_token, options), reader)

    # --- Sending ---------------------------------------------------------------------------------

    def _update(self, **changes: Any) -> None:
        with self._modifiers_lock:
            self._modifiers = dataclasses.replace(self._modifiers, **changes)

    def _raw(self, path: str, options: VaultRequestOptions | None) -> Callable[[Abandon], VaultRawResponse]:
        modifiers = self._modifiers.merge(options)
        query = query_parameters(options)

        def work(abandon: Abandon) -> VaultRawResponse:
            deadline = _deadline(self._options.request_timeout)
            with abandon.expire_at(deadline):
                sent = self._send_core("GET", path, None, query, modifiers, deadline, abandon)
            # The body isn't bound by the timeout.
            if sent.connection.sock is not None:
                sent.connection.sock.settimeout(None)
            return VaultRawResponse(sent.response, sent.connection.close)

        return work

    def _bytes(self, path: str, body: Buffer, options: VaultRequestOptions | None) -> Callable[[Abandon], VaultResponse[JsonDict] | None]:
        v1 = v1_path(_require_str(path, "path"))
        if not isinstance(body, Buffer):
            raise TypeError("body must be a buffer.")
        modifiers = self._modifiers.merge(options)
        query = query_parameters(options)

        def work(abandon: Abandon) -> VaultResponse[JsonDict] | None:
            with memoryview(body).cast("B") as view:
                return self._send("POST", v1, view, query, modifiers, JsonValue.read_json_dict, abandon)

        return work

    def _stream(self, path: str, body: _Readable, options: VaultRequestOptions | None) -> Callable[[Abandon], VaultResponse[JsonDict] | None]:
        v1 = v1_path(_require_str(path, "path"))
        if body is None or not callable(getattr(body, "readinto", None)):
            raise TypeError("body must be a binary stream.")
        modifiers = self._modifiers.merge(options)
        query = query_parameters(options)

        def work(abandon: Abandon) -> VaultResponse[JsonDict] | None:
            with SecureBuffer() as buffer:
                buffer.read_from(lambda b: body.readinto(b) or 0)
                with buffer.view() as view:
                    return self._send("POST", v1, view, query, modifiers, JsonValue.read_json_dict, abandon)

        return work

    def _prepare[T](self, method: str, path: str, body: object, query: Query | None, options: VaultRequestOptions | None,  # noqa: PLR0917 - private
                    reader: Callable[[JsonValue], T | None]) -> Callable[[Abandon], VaultResponse[T] | None]:
        # Checked, and the body written, before this returns, so a model the caller changes
        # afterwards isn't half-sent.
        modifiers = self._modifiers.merge(options)
        json = None
        if body is not None:
            json = SecureBuffer()
            try:
                JsonWriter(json).value(body)
            except BaseException:
                json.close()
                raise

        def work(abandon: Abandon) -> VaultResponse[T] | None:
            if json is None:
                return self._send(method, path, None, query, modifiers, reader, abandon)
            try:
                with json.view() as view:
                    return self._send(method, path, view, query, modifiers, reader, abandon)
            finally:
                json.close()

        return work

    def _send[T](self, method: str, path: str, body: memoryview | None, query: Query | None, modifiers: _Modifiers,  # noqa: PLR0917 - private
                 reader: Callable[[JsonValue], T | None], abandon: Abandon) -> VaultResponse[T] | None:
        # One request within the request timeout: sent, its whole body read, and parsed.
        timeout = self._options.request_timeout
        deadline = _deadline(timeout)
        timed_out = f"Vault didn't answer {method} {path} within {timeout}."
        try:
            with abandon.expire_at(deadline):
                return self._send_within(method, path, body, query, modifiers, reader, deadline, abandon)
        except _DeadlineExceededError:
            raise TimeoutError(timed_out) from None

    def _send_within[T](self, method: str, path: str, body: memoryview | None, query: Query | None, modifiers: _Modifiers,  # noqa: PLR0917 - private
                        reader: Callable[[JsonValue], T | None], deadline: float, abandon: Abandon) -> VaultResponse[T] | None:
        # _send's request, whose socket abandon shuts down at the deadline.
        sent = self._send_core(method, path, body, query, modifiers, deadline, abandon)
        try:
            lost = f"The connection was lost during Vault's response to {sent.request.method} {without_query(sent.request.url)}."
            body_stream = DeadlineBody(sent.response, sent.sock, deadline, _DeadlineExceededError, lost_message=lost, abandon=abandon)
            # sys/health answers 429, 472, 473, 501 and 503 with the health status itself.
            # Only 2xx is success: a 3xx that isn't a redirect to follow or refuse (303, 304,
            # 308 - a proxy's, Vault sends none) would otherwise read as a write that was made.
            status = sent.response.status
            if not 200 <= status <= 299 and path != _HEALTH_PATH:
                raise self._refusal(sent, body_stream)
            length = sent.response.length
            if length is not None and length > self.MAX_RESPONSE_LENGTH:
                raise VaultJsonError(f"Vault's response is {length} bytes, more than the {self.MAX_RESPONSE_LENGTH} this client reads.")
            with SecureBuffer(length or 0) as content:
                content.read_from(body_stream.readinto, self.MAX_RESPONSE_LENGTH)
                with content.view() as view:
                    self._redact_tokens(view, sent, modifiers, deadline, abandon)
                    return read_response(view, self._token_protector, reader, lambda: _check_deadline(deadline, abandon))
        finally:
            abandon.track(None)
            sent.response.close()
            sent.connection.close()

    @staticmethod
    def _refusal(sent: _Sent, body: DeadlineBody) -> VaultResponseError:
        # No more of a refusal is read than its errors could need: Vault's are a few hundred bytes, and
        # parsing a long one could outlast the deadline.
        buffer = bytearray(MAX_ERROR_BODY_LENGTH + 1)
        try:
            length = read_body(body, buffer)
            with memoryview(buffer) as whole, whole[:length] as view:
                return response_error(sent.response.status, view, sent.request.method, sent.request.url)
        finally:
            ArrayUtility.zero_memory(buffer)

    def _redact_tokens(self, body: memoryview, sent: _Sent, modifiers: _Modifiers, deadline: float, abandon: Abandon) -> None:
        # Overwrites with '*', in place and before the body is parsed, every data.id string in a token
        # lookup's response, and in any other response every data.id string equal to the token the
        # request was sent with or the client's own (an unwrapped lookup's response, or a lookup
        # reached by a path is_token_lookup doesn't recognise). Every other token a response carries is
        # protected as it's read; this one comes back as plain data, which would leave a token the
        # caller only holds protected as an ordinary str.
        ids = find_data_ids(body, lambda: _check_deadline(deadline, abandon))
        if not ids:
            return
        if is_token_lookup(sent.request.url):
            for start, length in ids:
                body[start:start + length] = b"*" * length
            return

        candidates = [sent.protected_token]
        own = self._modifiers.token
        if own is not None and own is not modifiers.token:
            candidates.append(self._get_token(own, deadline, abandon))
        for candidate in candidates:
            if candidate is None:
                continue
            try:
                token, token_length = decrypt_token(self._token_protector, candidate)
            except RuntimeError:
                continue  # No token this client could have sent.
            try:
                with memoryview(token) as whole, whole[:token_length] as held:
                    redact_ids_equal_to(body, ids, held)
            finally:
                ArrayUtility.zero_memory(token)

    def _send_core(self, method: str, path: str, body: memoryview | None, query: Query | None, modifiers: _Modifiers,  # noqa: PLR0917 - private
                   deadline: float, abandon: Abandon) -> _Sent:
        # Sends the request, retrying and following a redirect as configured, and calls the response
        # callbacks. The body of the response it returns is unread; the caller closes it.
        if self._closed[0]:
            raise RuntimeError("This Vault client has been closed.")
        require_request_path(path)
        target = _Target(self._https, self._host, self._port, self._prefix + path + query_string(query))

        limiter = self._options.rate_limiter
        if limiter is not None and not limiter.acquire(_remaining(deadline), abandon.wait):
            if abandon.abandoned:
                raise _abandoned()
            raise _DeadlineExceededError
        states = () if self._replication_states is None else self._replication_states.snapshot()

        # Asked for once per request; a provider's failure is its own to retry, so isn't retried here.
        protected_token = None if modifiers.token is None else self._get_token(modifiers.token, deadline, abandon)

        redirects = 1
        while True:
            sent = self._send_with_retries(method, target, path, body, modifiers, states, protected_token, deadline, abandon)
            try:
                location = self._redirect_target(sent, redirects)
            except BaseException:
                sent.response.close()
                sent.connection.close()
                raise
            if location is None:
                try:
                    for callback in modifiers.response_callbacks:
                        callback(sent.request, sent.response.status, sent.response.headers)
                    if self._replication_states is not None:
                        self._replication_states.record(sent.response.headers)
                except BaseException:
                    sent.response.close()
                    sent.connection.close()
                    raise
                return sent

            redirects -= 1
            self._logger.info("Vault redirected %s %s to %s; following it.", method, _logged_path(path), _logged_target(location.url),
                              extra={EVENT_ID_KEY: 2, EVENT_NAME_KEY: "FollowingRedirect"})
            sent.response.close()
            sent.connection.close()
            target = location

    def _redirect_target(self, sent: _Sent, redirects: int) -> _Target | None:
        # Where a redirect response says to go, if following it is allowed; None if it isn't one.
        status = sent.response.status
        if status not in {301, 302, 307}:
            return None

        request = sent.request
        header = sent.response.headers.get("Location")
        location = None
        parts = None
        port = None
        if header:
            with contextlib.suppress(ValueError):
                location = urljoin(request.url, header)
                candidate = urlsplit(location)
                port = candidate.port  # raises ValueError for one out of range, leaving parts None
                parts = candidate
        if parts is None or not parts.hostname:
            raise VaultRedirectError(status, "could not read the redirect location", None, request.method, request.url)
        if not self._options.follow_redirects:
            raise VaultRedirectError(status, "redirects are disabled", location, request.method, request.url)
        if redirects <= 0:
            raise VaultRedirectError(status, "at most one redirect is allowed", location, request.method, request.url)

        scheme = parts.scheme.lower()
        if request.url.lower().startswith("https:") and scheme != "https":
            raise VaultRedirectError(status, "the redirect would cause a protocol downgrade", location, request.method, request.url)
        if scheme != "https" and self._options.require_https:
            raise VaultRedirectError(status, "the redirect isn't to https, which require_https requires", location, request.method, request.url)
        if scheme != "https" and not (scheme == "http" and (is_loopback(parts.hostname) or self._options.allow_unencrypted_http)):
            raise VaultRedirectError(status, "the redirect would send the token over unencrypted http", location, request.method, request.url)
        own = (parts.hostname.lower(), _port_or_default(scheme == "https", port)) == (
            self._host.strip("[]").lower(), _port_or_default(self._https, self._port))
        if not own and parts.hostname.lower() not in self._redirect_hosts:
            raise VaultRedirectError(status, "the redirect would carry the token to another host; list it in redirect_hosts to allow it",
                                     location, request.method, request.url)

        path = parts.path or "/"
        return _Target(scheme == "https", parts.hostname, port, path + (f"?{parts.query}" if parts.query else ""))

    def _send_with_retries(self, method: str, target: _Target, path: str, body: memoryview | None, modifiers: _Modifiers,  # noqa: PLR0917 - private
                           states: tuple[str, ...], protected_token: str | None, deadline: float, abandon: Abandon) -> _Sent:
        # One request, sent until it succeeds, fails in a way not worth retrying, or runs out of retries.
        # A request that uses up its token (unwrap, rewrap) is retried only when Vault can't have
        # acted on it: it never left this process, or Vault answered that it didn't take it up. Any
        # other retry would find the token already used, and the wrapped secret lost. So is a POST,
        # unless replay_writes: sent twice, it may create a second token or secret ID, or a version. And
        # so is any request whose answer Vault wraps, whatever its method: each time it is carried out
        # Vault makes another wrapping token, and one whose answer was lost still unwraps the secret for
        # as long as it lasts, with no one to say it is there.
        retry = self._options.retry
        single_use = (is_single_use(path) or modifiers.response_wrapping_ttl > timedelta(0)
                      or (method == "POST" and not retry.replay_writes))
        attempt = 0
        while True:
            request = self._create_request(method, target, body, modifiers, states)
            for request_callback in modifiers.request_callbacks:
                request_callback(request)

            sent: _Sent | None = None
            failure: BaseException | None = None
            on_the_wire = [False]
            try:
                sent = self._send_once(target, request, body, protected_token, deadline, abandon, on_the_wire)
            except _DeadlineExceededError:
                raise
            except (OSError, http.client.HTTPException) as error:
                if abandon.abandoned:
                    raise _abandoned() from None
                if _remaining(deadline) <= 0:
                    raise _DeadlineExceededError from None
                if attempt >= retry.retry_max or not self._check_retry(0, error) or (single_use and on_the_wire[0]):
                    raise
                failure = error

            if sent is not None and (attempt >= retry.retry_max or not self._check_retry(sent.response.status, None)
                                     or (single_use and sent.response.status not in _NOT_TAKEN_UP)):
                return sent

            status = 0 if sent is None else sent.response.status
            delay = self._backoff(retry.retry_wait_min, retry.retry_wait_max, attempt, status)
            if not isinstance(delay, timedelta) or delay < timedelta(0):
                delay = timedelta(0)
            if sent is not None:
                abandon.track(None)
                sent.response.close()
                sent.connection.close()
            if delay.total_seconds() >= _remaining(deadline):
                raise _DeadlineExceededError

            reason = _logged_failure(failure, path) if failure is not None else f"{status}{reason_phrase(status)}"
            self._logger.warning("Vault request %s %s failed (%s); retry %d of %d in %s.", method, _logged_path(path), reason,
                                 attempt + 1, retry.retry_max, delay,
                                 extra={EVENT_ID_KEY: 1, EVENT_NAME_KEY: "Retrying"})
            if abandon.wait(delay.total_seconds()):
                raise _abandoned()
            attempt += 1

    def _send_once(self, target: _Target, request: VaultRequest, body: memoryview | None, protected_token: str | None,  # noqa: PLR0917 - private
                   deadline: float, abandon: Abandon, on_the_wire: builtins.list[bool] | None = None) -> _Sent:
        # One attempt: a connection of its own, the request with the token, if any, in its header -
        # decrypted into a bytearray zeroed once http.client has copied it.
        remaining = _remaining(deadline)
        if remaining <= 0:
            raise _DeadlineExceededError
        connection = self._connector_for(target).connect()
        # Connecting may take what's left of the deadline, and no more.
        connection.timeout = None if remaining == float("inf") else remaining
        try:
            # Tracked while connecting, so the deadline ends a TLS handshake fed a byte at a time.
            abandon.track(connection)
            connection.connect()
            sock = connection.sock
            if sock is None:
                raise ConnectionError("The connection to Vault was closed before the request was sent.")
            abandon.track(sock)
            self._put_request(connection, target, request, body, protected_token)
            set_remaining(sock, deadline, _DeadlineExceededError)
            # From here Vault may have the whole request, whatever happens to its answer.
            if on_the_wire is not None:
                on_the_wire[0] = True
            connection.endheaders(body)
            response = connection.getresponse()
            # Headers that arrived only after the deadline are as late as none.
            if _remaining(deadline) <= 0:
                raise _DeadlineExceededError
        except TimeoutError:
            connection.close()
            if abandon.abandoned:
                raise _abandoned() from None
            if _remaining(deadline) <= 0:
                raise _DeadlineExceededError from None
            raise
        except BaseException:
            connection.close()
            if abandon.abandoned:
                raise _abandoned() from None
            raise
        return _Sent(request, connection, response, sock, protected_token)

    def _put_request(self, connection: http.client.HTTPConnection, target: _Target, request: VaultRequest, body: memoryview | None,
                     protected_token: str | None) -> None:
        # The request line and headers, with the token, if any, decrypted into a bytearray zeroed
        # once http.client has copied it.
        connection.putrequest(request.method, target.path, skip_accept_encoding=True)
        for name, value in request.headers:
            connection.putheader(name, value)
        if body is not None:
            connection.putheader("Content-Length", str(len(body)))
        if protected_token is not None:
            token, length = decrypt_token(self._token_protector, protected_token)
            try:
                with memoryview(token) as view, view[:length] as header:
                    put_token(connection, header)
            finally:
                ArrayUtility.zero_memory(token)

    def _create_request(self, method: str, target: _Target, body: memoryview | None, modifiers: _Modifiers, states: tuple[str, ...]) -> VaultRequest:
        # A request carrying the client's headers, as vault-client-go's newRequest builds it; the
        # token is added only as it's sent.
        headers: builtins.list[tuple[str, str]] = [(REQUEST_HEADER, "true")]
        if modifiers.namespace:
            headers.append((NAMESPACE_HEADER, modifiers.namespace))
        content_type = False
        for name, values in modifiers.custom_headers.items():
            content_type |= name.lower() == "content-type"
            headers += ((name, value) for value in values)
        if body is not None and not content_type:
            headers.append(("Content-Type", "application/json"))
        headers.append(("User-Agent", USER_AGENT))
        headers += (("X-Vault-MFA", credential) for credential in modifiers.mfa_credentials)
        if modifiers.response_wrapping_ttl > timedelta(0):
            headers.append(("X-Vault-Wrap-TTL", format_go_duration(modifiers.response_wrapping_ttl)))
        if modifiers.replication_forwarding_mode is ReplicationForwardingMode.ALWAYS:
            headers.append(("X-Vault-Forward", "active-node"))
        elif modifiers.replication_forwarding_mode is ReplicationForwardingMode.INCONSISTENT:
            headers.append(("X-Vault-Inconsistent", "forward-active-node"))
        headers += ((INDEX_HEADER, state) for state in states)
        return VaultRequest(method, target.url, headers)

    def _connector_for(self, target: _Target) -> VaultConnector:
        # The client's connector for Vault's own address; for where a redirect points, one with the
        # same TLS context (and no server-name override, which named Vault's own host).
        if (target.https, target.host, target.port) == (self._https, self._host, self._port):
            return self._connector
        context = self._connector.ssl_context or (client_context(logger=self._logger) if target.https else None)
        # The client's own connector has warned of a context that doesn't verify.
        return VaultConnector(target.https, target.host, target.port, self._options.request_timeout, context, warn_unverified=False,
                              allow_unencrypted_http=bool(self._options.allow_unencrypted_http))

    def _get_token(self, provider: VaultTokenProvider, deadline: float, abandon: Abandon) -> str:
        # The protected token get_token returns, waited for within the deadline on a thread of its own.
        done = threading.Event()
        outcome: builtins.list[tuple[object, BaseException | None]] = []

        def run() -> None:
            try:
                outcome.append((provider.get_token(), None))
            except BaseException as error:  # re-raised on the requesting thread
                outcome.append((None, error))
            finally:
                done.set()

        threading.Thread(target=run, name="hkdfguard-vault-token", daemon=True).start()
        while not done.wait(min(_remaining(deadline), 0.05)):
            if abandon.abandoned:
                raise _abandoned()
            if _remaining(deadline) <= 0:
                raise _DeadlineExceededError
        token, error = outcome[0]
        if error is not None:
            raise error
        if not isinstance(token, str) or not token:
            raise RuntimeError("The Vault token provider returned no token.")
        return token



# --- For the generated methods -------------------------------------------------------------------


def send[T](client: VaultClient, method: str, path: str, body: object, query: Query | None, options: VaultRequestOptions | None,  # noqa: PLR0917 - the generated methods' one call
            reader: Callable[[JsonValue], T | None]) -> VaultResponse[T] | None:
    """Sends a request - ``body``, if any, as JSON - and reads Vault's response into a
    :class:`VaultResponse`; ``None`` if it has no body. The generated methods all come here."""
    return client._prepare(method, path, body, query, options, reader)(_abandon())


async def send_async[T](client: VaultClient, method: str, path: str, body: object, query: Query | None,  # noqa: PLR0917
                        options: VaultRequestOptions | None, reader: Callable[[JsonValue], T | None]) -> VaultResponse[T] | None:
    """:func:`send` on a thread of its own, abandoned if the awaiting task is cancelled."""
    return await _run_async(client._prepare(method, path, body, query, options, reader))


def mount_path_or(options: VaultRequestOptions | None, default_mount_path: str) -> str:
    """``options``' mount path, leading and trailing '/' trimmed, or ``default_mount_path``."""
    if options is None or options.mount_path is None:
        return default_mount_path
    return options.mount_path.strip("/") or default_mount_path


def secrets_mount_path_or(options: VaultRequestOptions | None, default_mount_path: str) -> str:
    """:func:`mount_path_or` for a secrets engine, whose requests go to /v1/{mount path}/...

    :raises ValueError: the mount path is Vault's own API: see :func:`check_secrets_mount_path`
    """
    mount_path = mount_path_or(options, default_mount_path)
    check_secrets_mount_path(mount_path, allow_reserved_nested_segments=_allows_reserved(options))
    return mount_path


def escape_secret_path(value: str, options: VaultRequestOptions | None) -> str:
    """:func:`escape_path_segment` for a parameter that goes straight after a secrets engine's mount
    path (a KV version 1 path).

    :raises TypeError: ``value`` isn't a ``str``
    :raises ValueError: it could be Vault's own API: see :func:`check_secret_path_after_mount`
    """
    check_secret_path_after_mount(_require_str(value, "path"), allow_reserved_nested_segments=_allows_reserved(options))
    return escape_path_segment(value)


def _allows_reserved(options: VaultRequestOptions | None) -> bool:
    return options is not None and options.allow_reserved_mount_segments is True


def escape_path_segment(value: str) -> str:
    """``value`` as one path segment: everything but A-Z, a-z, 0-9, '-', '_', '.' and '~'
    percent-encoded as UTF-8, '/' included.

    :raises TypeError: ``value`` isn't a ``str``
    """
    return "".join(chr(b) if b in _UNRESERVED else f"%{b:02X}" for b in _require_str(value, "value").encode("utf-8", "surrogatepass"))


def query_parameters(options: VaultRequestOptions | None) -> Query:
    """``options``' query parameters, in a fresh list to add the endpoint's own to."""
    return [] if options is None else [(str(name), str(value)) for name, value in options.query_parameters]


def format_query_value(value: str | bool | int) -> str:
    """``value`` as a query parameter: a bool as true or false."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def query_string(query: Query | None) -> str:
    """``query``, sorted by name (values of one name keep their order) as Go's url.Values.Encode sorts it."""
    if not query:
        return ""
    ordered = sorted(query, key=lambda parameter: parameter[0])
    return "?" + "&".join(f"{escape_path_segment(name)}={escape_path_segment(value)}" for name, value in ordered)


def v1_path(path: str) -> str:
    """``path`` under /v1/, whether or not it starts with "/", "v1/" or "/v1/" already."""
    if path.startswith("/v1/"):
        return path
    if path.startswith("v1/"):
        return "/" + path
    if path.startswith("/"):
        return "/v1" + path
    return "/v1/" + path


def require_request_path(path: str) -> None:
    """Refuses a request path that would not reach the endpoint it names: one holding ``?`` or
    ``#``, which would start a query or fragment of the caller's making, or a ``.`` or ``..``
    segment - written as it is or percent-encoded, alone or inside an escaped parameter
    (``a%2F..%2Fb``) - which Vault's server resolves, so a name taken from elsewhere could climb
    out of its mount. Checked before anything is sent. The path isn't quoted: it may not be the
    caller's own.

    :raises ValueError: ``path`` holds one
    """
    if "?" in path or "#" in path:
        raise ValueError("A Vault request path can't hold '?' or '#': give query parameters in VaultRequestOptions.query_parameters.")
    if any(segment in {".", ".."} for segment in unquote(path).split("/")):
        raise ValueError("A Vault request path can't hold a '.' or '..' segment, in a path parameter either.")


# --- Internals -----------------------------------------------------------------------------------


async def _run_async[T](work: Callable[[Abandon], T], discard: Callable[[T], object] | None = None) -> T:
    # Runs work on a thread of its own; cancelling the awaiting task abandons it. A result that
    # arrives once the task is cancelled is handed to discard.
    loop = asyncio.get_running_loop()
    future: asyncio.Future[T] = loop.create_future()
    abandon = _abandon()

    def settle(result: T | None, error: BaseException | None) -> None:
        if future.cancelled():
            if error is None and discard is not None:
                discard(result)  # type: ignore[arg-type]  # set when error is None
            return
        if error is not None:
            future.set_exception(error)
        else:
            future.set_result(result)  # type: ignore[arg-type]

    def run() -> None:
        try:
            result = work(abandon)
        except BaseException as error:  # handed to the awaiting task
            _call_soon(loop, settle, None, error)
        else:
            if not _call_soon(loop, settle, result, None) and discard is not None:
                discard(result)

    threading.Thread(target=run, name="hkdfguard-vault-client", daemon=True).start()
    try:
        return await future
    except asyncio.CancelledError:
        abandon.abandon()
        raise


def _call_soon(loop: asyncio.AbstractEventLoop, callback: Callable[..., None], *args: object) -> bool:
    try:
        loop.call_soon_threadsafe(callback, *args)
    except RuntimeError:  # the loop has closed
        return False
    return True


def _with_token(wrapping_token: VaultTokenProvider, options: VaultRequestOptions | None) -> VaultRequestOptions:
    if not isinstance(wrapping_token, VaultTokenProvider):
        raise TypeError("wrapping_token must be a VaultTokenProvider.")
    return dataclasses.replace(options or VaultRequestOptions(), token=wrapping_token)


def _require_str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str.")
    return value


def _require_body(body: object) -> Mapping[str, object]:
    if not isinstance(body, Mapping):
        raise TypeError("body must be a Mapping.")
    return body


def _deadline(timeout: timedelta) -> float:
    return float("inf") if not timeout else time.monotonic() + timeout.total_seconds()


def _port_or_default(https: bool, port: int | None) -> int:
    return port if port is not None else (443 if https else 80)


def _logged_path(path: str) -> str:
    # path as a log record may show it: a KV path ends in the secret's name, and a secret's name is
    # logged only while sensitive logging is on.
    return without_query(path) if HkdfGuardTelemetry.ROOT.sensitive_logging_enabled else REDACTED_NAME


def _logged_target(url: str) -> str:
    # Where a redirect goes, as a log record may show it: its path names the secret as the request's
    # does, so only the server is given while sensitive logging is off.
    shown = without_query(url)
    if HkdfGuardTelemetry.ROOT.sensitive_logging_enabled:
        return shown
    scheme, separator, rest = shown.partition("://")
    return f"{scheme}{separator}{rest.partition('/')[0]}"


def _logged_failure(failure: BaseException, path: str) -> str:
    # failure as a log record may show it, without the path if its message quotes the request.
    if HkdfGuardTelemetry.ROOT.sensitive_logging_enabled:
        return repr(failure)
    named = without_query(path)
    return f"{type(failure).__name__}: {HkdfGuardTelemetry.ROOT.logged_error(failure, named, named.removeprefix('/v1/'))}"


def is_single_use(path: str) -> bool:
    """Whether ``path`` (under /v1/) uses up the token it is sent with - sys/wrapping/unwrap or
    rewrap - as Vault reads it: percent-decoded, with empty segments and a trailing slash ignored,
    under any namespace given in the path (``/v1/ns1/sys/wrapping/unwrap``). A secret under a mount
    that happens to end so is taken for one too: it is only retried less."""
    segments = [segment for segment in unquote(path).split("/") if segment]
    return len(segments) >= 4 and segments[0] == "v1" and segments[-3:-1] == ["sys", "wrapping"] and segments[-1] in {"unwrap", "rewrap"}


def _check_deadline(deadline: float, abandon: Abandon) -> None:
    # While a response is parsed, which nothing else would interrupt.
    if abandon.abandoned:
        raise _abandoned()
    if _remaining(deadline) <= 0:
        raise _DeadlineExceededError


def _remaining(deadline: float) -> float:
    return deadline - time.monotonic()


def _abandon() -> Abandon:
    return Abandon(_ABANDONED)


def _abandoned() -> ConnectionAbortedError:
    return ConnectionAbortedError(_ABANDONED)
