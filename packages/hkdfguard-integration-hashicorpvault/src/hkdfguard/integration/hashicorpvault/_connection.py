"""How every Vault integration checks where it connects and what it sends, and how it retries."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from collections.abc import Buffer, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import ClassVar, Final
from urllib.parse import unquote, urlsplit

from hkdfguard.integration.hashicorpvault._tls import VaultTlsOptions, check_tls_options

TOKEN_HEADER: Final = "X-Vault-Token"  # noqa: S105 - a header name
"""The header every request carries its token in."""

MIN_RETRY_COUNT: Final = 3
"""The fewest retries of a transient failure an integration's options allow."""

MAX_RETRY_COUNT: Final = 10
"""The most retries of a transient failure an integration's options allow."""

MAX_RETRY_DELAY: Final = timedelta(seconds=10)
"""The longest wait between retries, before the random 0-100 ms each adds."""

_IPV4_LITERAL: Final = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
_PATH_SEGMENT: Final = re.compile(r"[A-Za-z0-9._-]+")


@dataclass(frozen=True, slots=True, kw_only=True)
class VaultConnectionOptions:
    """What every Vault integration's options hold - the mount and namespace it calls, and how it
    connects - and their limits: the base of the secret cache's and the pipeline writer's options,
    which add their own. Immutable; change some values with :func:`dataclasses.replace`. The values
    are checked by :func:`check_connection_options`, which the integration's constructor calls, not
    here."""

    MIN_RETRY_COUNT: ClassVar[int] = MIN_RETRY_COUNT
    """The fewest retries :attr:`retry_count` allows."""

    MAX_RETRY_COUNT: ClassVar[int] = MAX_RETRY_COUNT
    """The most retries :attr:`retry_count` allows."""

    MAX_RETRY_DELAY: ClassVar[timedelta] = MAX_RETRY_DELAY
    """The longest wait between retries, before the random 0-100 ms each adds."""

    mount_path: str
    """Where the secrets engine is mounted, e.g. ``"secret/team-a"``; each integration's options
    default it to their engine's usual mount."""

    namespace: str | None = None
    """The Vault Enterprise namespace every request is made in, e.g. ``"team-a/prod"``; ``None`` (the
    default) for the root namespace. Sent as X-Vault-Namespace, as VAULT_NAMESPACE is."""

    timeout: timedelta = timedelta(seconds=30)
    """How long one attempt may take: getting the token, or one request and Vault's whole response.
    A call that keeps failing transiently makes up to :attr:`retry_count` + 1 attempts, with the
    waits between them."""

    retry_count: int = MIN_RETRY_COUNT
    """How many times a request that failed transiently is retried: one that got no answer
    (connection refused or reset, DNS), lost its connection mid-response, timed out, or was answered
    429 or a 5xx other than 501 (Vault answers 503 while sealed or electing a leader). Anything else -
    a 400 or 403, a 404 naming an error, a token source's or provider's failure, the caller's
    cancellation - isn't retried. :attr:`MIN_RETRY_COUNT`-:attr:`MAX_RETRY_COUNT`."""

    retry_delay: timedelta = timedelta(milliseconds=200)
    """The wait before the first retry, doubling before each retry after it, up to
    :attr:`MAX_RETRY_DELAY`. Every wait also adds a random 0-100 ms, so many clients reconnecting at
    once don't all retry together. Zero to :attr:`MAX_RETRY_DELAY`."""

    ssl_context: ssl.SSLContext | None = None
    """The TLS settings of every https request, e.g. a context trusting a private CA
    (``ssl.create_default_context(cafile=...)``) or presenting a client certificate. ``None`` (the
    default) for the system's trust store, with certificate and host name verification. Refused if it
    logs its keys (``keylog_filename``, which ``ssl.create_default_context`` sets from
    SSLKEYLOGFILE). Unused for an http address. Not with :attr:`tls`. Used as given, not copied:
    each request connects with it, so a later change to it applies to the next request."""

    tls: VaultTlsOptions | None = None
    """The TLS settings of every https request as the other ports and Vault's own variables give
    them: a CA bundle or PKCS#12 trust store, a client certificate and key from PEM or a PKCS#12 key
    store whose password is protected by the key ring, a server name. Read once, by the
    integration's constructor. ``None`` (the default) for :attr:`ssl_context`'s default. Not with
    :attr:`ssl_context`."""

    require_https: bool = False
    """Refuses an http address even on loopback, where a local Vault Agent or dev server may otherwise
    be reached without TLS. Set it where Vault is always reached over https, so a changed address
    can't send tokens to whatever listens on this machine."""

    allow_reserved_mount_segments: bool = False
    """Allows ``sys``, ``auth`` and ``identity`` after the first segment of :attr:`mount_path`, as in
    ``"team/sys"``, for an engine really mounted there. Off, since Vault Enterprise and HCP Vault
    take a namespace as a path prefix: ``"admin/sys"`` is namespace admin's sys API. A first
    segment of ``sys``, ``auth`` or ``identity`` is still refused regardless (:func:`check_secrets_mount_path`). With KV version 1 it also lets a
    secret's path hold one (:func:`check_secret_path_after_mount`)."""


def check_connection_options(options: VaultConnectionOptions) -> None:
    """Refuses connection options no integration accepts.

    :raises TypeError: ``options`` isn't :class:`VaultConnectionOptions`, or holds a value of the
        wrong type
    :raises ValueError: a mount path or namespace that isn't a Vault path (:func:`is_valid_path`), a
        mount path that is Vault's own API (:func:`check_secrets_mount_path`), a
        timeout that isn't positive, a retry count or delay out of range, or both ``ssl_context`` and
        ``tls``
    """
    if not isinstance(options, VaultConnectionOptions):
        raise TypeError("options must be VaultConnectionOptions.")
    if not isinstance(options.timeout, timedelta) or not isinstance(options.retry_delay, timedelta):
        raise TypeError("timeout and retry_delay must be timedeltas.")
    if not isinstance(options.retry_count, int) or isinstance(options.retry_count, bool):
        raise TypeError("retry_count must be an int.")
    if not isinstance(options.require_https, bool) or not isinstance(options.allow_reserved_mount_segments, bool):
        raise TypeError("require_https and allow_reserved_mount_segments must be bools.")
    check_tls_options(options.ssl_context, options.tls)
    if not is_valid_path(options.mount_path):
        raise ValueError(f"The mount path '{options.mount_path}' isn't a Vault path.")
    check_secrets_mount_path(options.mount_path, allow_reserved_nested_segments=options.allow_reserved_mount_segments)
    if options.namespace is not None and not is_valid_path(options.namespace):
        raise ValueError(f"The namespace '{options.namespace}' isn't a Vault path.")
    if options.timeout <= timedelta(0):
        raise ValueError(f"The timeout must be positive; it is {options.timeout}.")
    if not MIN_RETRY_COUNT <= options.retry_count <= MAX_RETRY_COUNT:
        raise ValueError(f"The retry count must be {MIN_RETRY_COUNT}-{MAX_RETRY_COUNT}; it is {options.retry_count}.")
    if not timedelta(0) <= options.retry_delay <= MAX_RETRY_DELAY:
        raise ValueError(f"The retry delay must be zero to {MAX_RETRY_DELAY}; it is {options.retry_delay}.")


RESERVED_MOUNT_SEGMENTS: Final = frozenset({"sys", "auth", "identity"})
"""What Vault itself serves directly under /v1/, and under each namespace's path: never where a
secrets engine is mounted."""


def check_secrets_mount_path(mount_path: str, *, allow_reserved_nested_segments: bool = False) -> None:
    """Refuses a secrets engine's mount path that holds ``sys``, ``auth`` or ``identity`` as one of its
    ``/``-separated segments, ignoring ASCII case. Those are Vault's own APIs, at the top level and
    under every namespace: a KV read with the mount path ``admin/sys`` calls namespace admin's sys
    API. A mount path often comes from configuration; this keeps what it can reach to secrets
    engines. It doesn't stop one engine's method being sent to another engine.

    :param allow_reserved_nested_segments: allow them after the first segment, which is refused regardless
    :raises ValueError: the mount path holds one where it may not
    """
    first = True
    # Vault decodes the path before it routes it.
    for segment in filter(None, unquote(mount_path).split("/")):
        if _is_reserved(segment) and (first or not allow_reserved_nested_segments):
            where, remedy = ("", ".") if first else (" under a namespace", "; set allow_reserved_mount_segments if an engine really is mounted there.")
            raise ValueError(f"The mount path {mount_path[:256]!r} has the segment '{segment}', which is Vault's own API{where} and never where a "
                             f"secrets engine is mounted{remedy}")
        first = False


def is_allowed_secret_path_after_mount(path: str, *, allow_reserved_nested_segments: bool = False) -> bool:
    """Whether ``path``, a secret's path that goes straight after its engine's mount path, as a KV version 1
    path does, may be sent: not if one of its segments is ``sys``, ``auth`` or ``identity``. When the
    mount path is really a namespace, mount path ``admin`` and path ``sys/policies/acl/x`` call
    namespace admin's sys API, whatever :func:`check_secrets_mount_path` made of ``admin``."""
    return allow_reserved_nested_segments or not any(map(_is_reserved, unquote(path).split("/")))


def check_secret_path_after_mount(path: str, *, allow_reserved_nested_segments: bool = False) -> None:
    """Refuses a path :func:`is_allowed_secret_path_after_mount` doesn't allow.

    :raises ValueError: a segment of it is ``sys``, ``auth`` or ``identity``, and that isn't allowed
    """
    if not is_allowed_secret_path_after_mount(path, allow_reserved_nested_segments=allow_reserved_nested_segments):
        raise ValueError("The secret's path has a segment that is Vault's own API (sys, auth or identity), which it calls if what comes before it is "
                         "a namespace; set allow_reserved_mount_segments if the mount path really is a secrets engine.")


def _is_reserved(segment: str) -> bool:
    return segment.isascii() and segment.lower() in RESERVED_MOUNT_SEGMENTS


def api_base(address: str, *, require_https: bool = False) -> tuple[bool, str, int | None, str]:
    """Whether Vault's address is https, its host and port, and the path of /v1/ under it.

    :param require_https: see :func:`parse_address`
    :raises TypeError: ``address`` isn't a ``str``
    :raises ValueError: see :func:`parse_address`
    """
    https, host, port, prefix = parse_address(address, require_https=require_https)
    return https, host, port, prefix + "/v1/"


def parse_address(address: str, *, allow_unencrypted_http: bool | None = None,
                  require_https: bool = False) -> tuple[bool, str, int | None, str]:
    """Whether Vault's address is https, its host and port, and its path with no trailing '/' - the
    prefix of every request's path (Vault behind a reverse proxy).

    :param allow_unencrypted_http: ``True`` allows http anywhere, not only on loopback; ``None`` for
        a caller with no such option, which the refusal then doesn't mention
    :param require_https: ``True`` refuses http even on loopback
    :raises TypeError: ``address`` isn't a ``str``
    :raises ValueError: ``address`` is a unix socket or isn't absolute, would send tokens in the
        clear (http anywhere but loopback, unless allowed), is http with ``require_https``, or holds
        credentials, a query or a fragment
    """
    if not isinstance(address, str):
        raise TypeError("address must be a str.")
    parts = urlsplit(address)
    scheme = parts.scheme.lower()
    if scheme == "unix":
        raise ValueError(f"Vault's address {redacted(address)} is a unix socket, which can't be connected to here: reach Vault (or its agent) "
                         "over https, or http on loopback.")
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        host, port = None, None
    if not scheme or not parts.netloc or not host:
        raise ValueError(f"Vault's address {redacted(address)} isn't absolute, e.g. https://vault.example.com:8200.")

    if scheme != "https" and require_https:
        raise ValueError(f"Vault's address {redacted(address)} must be https: require_https is set.")
    if scheme != "https" and not (scheme == "http" and (allow_unencrypted_http or is_loopback(host))):
        option = "" if allow_unencrypted_http is None else ", or with allow_unencrypted_http"
        raise ValueError(f"Vault's address {redacted(address)} must be https; http is allowed only on a loopback address (a local Vault Agent or "
                         f"dev server){option}, since every request carries a token.")
    # '@' anywhere, not only in the host part: "https://admin:12/34@host" reads as host "admin", port 12.
    if "@" in address or "?" in address or "#" in address:
        raise ValueError(f"Vault's address {redacted(address)} must not hold credentials, a query or a fragment.")

    return scheme == "https", host, port, parts.path.rstrip("/")


def is_valid_path(path: object) -> bool:
    """Whether ``path`` is '/'-separated segments, each :func:`is_valid_segment`: a path that stays
    where it's put."""
    return isinstance(path, str) and all(is_valid_segment(segment) for segment in path.split("/"))


def is_valid_segment(segment: str) -> bool:
    """Whether ``segment`` is letters, digits, '.', '_' and '-', and neither "." nor ".."."""
    return _PATH_SEGMENT.fullmatch(segment) is not None and segment not in {".", ".."}


def is_valid_token(token: Buffer) -> bool:
    """Whether ``token`` can go in a header: non-empty printable ASCII, with no spaces."""
    view = memoryview(token).cast("B")
    return len(view) > 0 and all(0x21 <= b <= 0x7E for b in view)


def retry_delay(base_delay: timedelta, retry: int, jitter_millis: int) -> timedelta:
    """The wait before retry number ``retry`` (0 for the first): ``base_delay``, doubled for each
    retry before it, at most :data:`MAX_RETRY_DELAY` - plus ``jitter_millis``."""
    backoff = MAX_RETRY_DELAY if retry >= 30 else base_delay * (1 << retry)
    return min(backoff, MAX_RETRY_DELAY) + timedelta(milliseconds=jitter_millis)


def redacted(address: str) -> str:
    """``address`` as a message may quote it: its scheme, host, port and path, in quotes - never its
    user info, query or fragment, any of which can hold a secret. One that can't be read as
    scheme://host isn't quoted at all, nor is one with a scheme other than http, https or unix,
    whose path can be anything: "admin:password@host" reads as the scheme "admin". Nor is one with an
    '@' outside what reads as its host: in "https://admin:1234?x@host" the user info is cut short by
    the '?', and "admin:1234" would read as a host and port."""
    try:
        parts = urlsplit(address)
        port = parts.port
    except ValueError:
        return "(not shown: it can't be read as scheme://host)"
    scheme = parts.scheme.lower()
    if not scheme:
        return "(not shown: it can't be read as scheme://host)"
    if scheme not in {"http", "https", "unix"}:
        return f"(not shown beyond its scheme, '{scheme}')"
    if "@" in address and "@" not in parts.netloc:
        return "(not shown: it may hold credentials)"
    host = parts.netloc.rpartition("@")[2].rpartition(":")[0] if port is not None else parts.netloc.rpartition("@")[2]
    return f"'{scheme}://{host}{'' if port is None else f':{port}'}{parts.path}'"


def is_loopback(host: str, resolve: Callable[[str], list[str]] | None = None) -> bool:
    """Whether ``host`` is on this machine, so plain http may carry a token to it: an IP literal on
    the loopback network (127.0.0.0/8, ::1), or ``localhost`` when it resolves only to loopback
    addresses. The name alone isn't enough: a hosts file entry, or DNS where the name isn't in it,
    could send it anywhere. No other name is resolved. The connection resolves the name again, and
    checks the address it reached (:class:`VaultConnector`).

    :param resolve: the addresses a name resolves to; :func:`socket.getaddrinfo`'s, but for tests
    """
    if host.lower() == "localhost":
        try:
            addresses = (resolve or _resolve)(host)
            return bool(addresses) and all(ipaddress.ip_address(a.partition("%")[0]).is_loopback for a in addresses)
        except (OSError, ValueError):
            return False
    if ":" not in host and not _IPV4_LITERAL.fullmatch(host):
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_loopback_address(address: str) -> bool:
    """Whether ``address``, an IP address as a socket gives it, is on the loopback network."""
    try:
        parsed = ipaddress.ip_address(address.partition("%")[0])
    except ValueError:
        return False
    mapped = parsed.ipv4_mapped if isinstance(parsed, ipaddress.IPv6Address) else None
    return (mapped or parsed).is_loopback


def _resolve(host: str) -> list[str]:
    return [str(info[4][0]) for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)]
