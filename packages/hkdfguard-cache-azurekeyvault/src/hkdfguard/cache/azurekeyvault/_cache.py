"""A protected read-only cache over the secrets in one Azure Key Vault."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Mapping
from datetime import timedelta
from types import TracebackType
from typing import Any, ClassVar, Final, Self
from urllib.parse import urlsplit

from azure.core.credentials import TokenCredential
from azure.core.exceptions import HttpResponseError
from azure.keyvault.secrets import SecretClient
from hkdfguard.abstractions import CryptographicError, KeyRing
from hkdfguard.cache import RemoteSecretCache, SecretNameMatching, SecretValueSink
from hkdfguard.cache._azure_key_vault_transport import KeyVaultTransport
from hkdfguard.cache.azurekeyvault._capture import CAPTURE_OPTION, Capture, SecretCapturePolicy

_POLICY: Final = SecretCapturePolicy()

# Client options that would put a policy of the application's closer to the network than the capture
# policy - where it would see every secret's value - or replace the pipeline the policy is in, or are
# the cache's own to set.
_REFUSED_OPTIONS: Final = {
    "vault_url": "the cache passes the vault URL itself",
    "credential": "the cache passes the credential itself",
    "policies": "it replaces the pipeline, the capture policy with it",
    "generated_client": "it replaces the client, the capture policy with it",
    "authentication_policy": "it runs closer to the network than the capture policy, and would see every secret's value",
    "custom_hook_policy": "it runs closer to the network than the capture policy, and would see every secret's value",
    "raw_response_hook": "it runs closer to the network than the capture policy, and would see every secret's value",
    "logging_policy": "it runs closer to the network than the capture policy, and could log every secret's value",
    "http_logging_policy": "it runs closer to the network than the capture policy, and could log every secret's value",
    "verify_challenge_resource": "turned off, a vault_url that isn't Key Vault's could be handed the bearer token",
    "connection_verify": "turned off or replaced, Key Vault's certificate wouldn't be verified as the system's trust store does",
}


def check_vault_url(vault_url: str) -> None:
    """Refuses a ``vault_url`` that isn't a vault's address alone - ``https://<vault>.vault.azure.net/``,
    a port allowed - since SecretClient sends its bearer token wherever the URL points, path and all.
    The URL isn't quoted: it may hold credentials.

    :raises ValueError: it isn't https, has no host, or holds credentials, a path, a query or a fragment
    """
    if not isinstance(vault_url, str):
        raise TypeError("vault_url must be a str.")
    try:
        parts = urlsplit(vault_url.strip())
        parts.port  # noqa: B018 - raises ValueError for one that isn't a port
    except ValueError:
        parts = None
    if (parts is None or parts.scheme.lower() != "https" or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.path not in {"", "/"} or parts.query or parts.fragment or "?" in vault_url or "#" in vault_url):
        raise ValueError("vault_url must be the vault's https address alone, such as https://my-vault.vault.azure.net/: "
                         "no credentials, path, query or fragment.")

_ASCII_LETTERS_DIGITS_HYPHEN: Final = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")


class AzureKeyVaultSecretCache(RemoteSecretCache):
    """A :class:`~hkdfguard.abstractions.ProtectedReadOnlyCache` over the secrets in one Azure Key
    Vault. The first lookup of a name that isn't cached yet reads that one secret (its current
    version) with Get Secret; fetching, encryption, caching and telemetry are
    :class:`~hkdfguard.cache.RemoteSecretCache`'s. This class never lists the vault's secrets, so the
    identity needs only ``get`` on secrets (the Key Vault Secrets User role), never ``list``.

    Key Vault secret names are 1-:attr:`MAX_SECRET_NAME_LENGTH` ASCII letters, digits and hyphens,
    compared ignoring case, so ``"Db-Password"`` and ``"DB-PASSWORD"`` are one entry and one secret.
    Any other name (a configuration path such as ``"ConnectionStrings:Admin"``, say) is reported
    missing without a call - and is never spliced into a request URL, so the cache can sit in a
    :class:`~hkdfguard.cache.ProtectedCacheCollection` beside sources with other naming rules.

    A secret whose value is a JSON object, such as ``{"username":"app","password":"..."}``, is cached
    whole under its name and each member under ``"name#key"`` - ``"Db-Login#password"`` - all from
    one call (see RemoteSecretCache). Keys are matched exactly, though secret names aren't. The
    secret's content type isn't consulted: any value that isn't one JSON object is cached whole only.

    A secret that doesn't exist (Key Vault's own 404, whose error code is ``SecretNotFound``; any
    other 404, a proxy's or a gateway's, is a failure) or whose value is empty is reported missing. Any other
    failure (access denied, a disabled secret, the vault unreachable, a credential that can't get a
    token) propagates as the Azure SDK's exception - an ``HttpResponseError`` (``status_code`` says
    which), ``ClientAuthenticationError`` or ``ServiceRequestError``.

    The secret never becomes a ``str``. The cache builds its own ``SecretClient`` with a pipeline
    policy that reads the response body into a bytearray of the library's own, takes the value out of
    it, and hands SecretClient the body with the value blanked; every bytearray holding the value is
    zeroed. What can't be zeroed: the immutable ``bytes`` chunks the HTTP stack (requests and urllib3,
    by default) reads the body in, which are copied out and dropped, and the stack's own buffers (TLS
    decryption, socket reads). The sink travels with each request, never on the client, so concurrent
    fetches - from any threads, through the one client - each capture their own response.

    decrypt_async and find_max_decrypted_length_async fetch through the same synchronous client in a
    worker thread (RemoteSecretCache's default ``_fetch_async``), so they work from any event loop
    with no asyncio HTTP library installed; cancelling the lookup stops it waiting, but the request
    runs on to its end and what it hands over is refused, never cached.

    Close the cache (or use it as a context manager) to close its client's HTTP session.
    """

    MAX_SECRET_NAME_LENGTH: ClassVar[int] = 127
    """The longest name Key Vault accepts for a secret."""

    def __init__(self, vault_url: str, credential: TokenCredential, key_ring: KeyRing, logger: logging.Logger | None = None, *,
                 client_options: Mapping[str, Any] | None = None,
                 miss_lifetime: timedelta = RemoteSecretCache.DEFAULT_MISS_LIFETIME, clock: Callable[[], float] | None = None) -> None:
        """A cache over the vault at ``vault_url``. No call is made until a secret is requested.

        :param vault_url: the vault to read secrets from: ``https://{vault}.vault.azure.net/``
        :param credential: authenticates every call to Key Vault, e.g. a managed identity
            (``azure.identity.ManagedIdentityCredential``, or ``DefaultAzureCredential``, which finds it)
        :param key_ring: supplies the key every fetched secret is encrypted under; owned by the caller
            - the cache never closes keys
        :param logger: optional; see :class:`~hkdfguard.cache.RemoteSecretCache`
        :param client_options: (keyword only) keyword arguments for the cache's ``SecretClient`` - its
            ``api_version``, ``transport``, retry options, ``per_call_policies`` and
            ``per_retry_policies``; copied at construction, so the caller's mapping (and any list in
            it) is left as it is. The capture policy is added after the application's per-retry
            policies, so they see only redacted bodies. ``logging_enable`` is safe: the logging
            policy never sees a captured body (see ``SecretCapturePolicy``). Options that would put a
            policy of the application's closer to the network than the capture policy, or replace the
            pipeline, are refused: ``policies``, ``generated_client``, ``authentication_policy``,
            ``custom_hook_policy``, ``raw_response_hook``, ``logging_policy``,
            ``http_logging_policy``, ``verify_challenge_resource`` and ``connection_verify``.
            The environment's proxy and certificate settings
            (``HTTPS_PROXY``, ``ALL_PROXY``, ``REQUESTS_CA_BUNDLE``, ``CURL_CA_BUNDLE``) are ignored:
            name a proxy with ``proxies``, or pass ``use_env_settings=True`` to use them all.
            ``SSLKEYLOGFILE`` is ignored even then. None of this
            reaches a ``transport`` or ``session`` given here, or the credential, which has an HTTP client of its
            own: configure those yourself.
        :param miss_lifetime: how long a missing secret is remembered, 5 seconds by default; see
            :class:`~hkdfguard.cache.RemoteSecretCache`, as for ``clock``
        :raises TypeError: ``vault_url``, ``credential`` or ``key_ring`` is ``None``, or
            ``client_options`` isn't a mapping
        :raises ValueError: ``vault_url`` isn't a vault's https address alone (see
            :func:`check_vault_url`), or ``client_options`` names an option the cache
            refuses
        """
        super().__init__(key_ring, SecretNameMatching.IGNORE_ASCII_CASE, logger, miss_lifetime=miss_lifetime, clock=clock)
        if vault_url is None:
            raise TypeError("vault_url must not be None.")
        if credential is None:
            raise TypeError("credential must not be None.")
        if client_options is not None and not isinstance(client_options, Mapping):
            raise TypeError("client_options must be a mapping of keyword arguments.")

        check_vault_url(vault_url)
        options = dict(client_options or {})
        for name, reason in _REFUSED_OPTIONS.items():
            if name in options:
                raise ValueError(f"client_options must not set {name}: {reason}.")
        # Otherwise the environment alone (HTTPS_PROXY, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE) could route
        # every secret through another host and choose the certificates that vouch for it. azure-core
        # reads this only for a transport it creates; a transport given is as its owner made it.
        options.setdefault("use_env_settings", False)
        # azure-core would make one of the same options, but log its TLS keys where SSLKEYLOGFILE says.
        if options.get("transport") is None and options.get("session") is None:
            options["transport"] = KeyVaultTransport(**options)

        per_retry = options.pop("per_retry_policies", None)
        policies: list[Any] = [] if per_retry is None else list(per_retry) if isinstance(per_retry, Iterable) else [per_retry]
        self._client = SecretClient(vault_url, credential, per_retry_policies=[*policies, _POLICY], **options)

    @classmethod
    def is_valid_secret_name(cls, name: str | None) -> bool:
        """Whether Key Vault accepts ``name`` as a secret name: 1-127 ASCII letters, digits and hyphens."""
        return (isinstance(name, str) and 0 < len(name) <= cls.MAX_SECRET_NAME_LENGTH
                and all(c in _ASCII_LETTERS_DIGITS_HYPHEN for c in name))

    def _is_valid_name(self, name: str) -> bool:
        return self.is_valid_secret_name(name)

    def _fetch(self, name: str, value: SecretValueSink) -> None:
        # The value reaches the sink through the capture policy; what SecretClient returns holds it
        # blanked, so it isn't read here.
        capture = Capture(value)
        options: dict[str, Any] = {CAPTURE_OPTION: capture}
        try:
            secret = self._client.get_secret(name, **options)
        except HttpResponseError as error:
            if _is_secret_not_found(error):
                return
            raise

        if not capture.captured:
            raise RuntimeError("Key Vault's response didn't pass through the cache's capture policy.")
        # Key Vault's names ignore case, so the answer may differ from the request in case only. The
        # value is in the sink already; raising discards it, since a fetch's values are kept only once
        # it returns.
        answered = _secret_name_of(getattr(secret, "id", None))
        if answered is None or answered.lower() != name.lower():
            raise CryptographicError(f"Key Vault answered a request for secret {name!r} with another secret.")

    def close(self) -> None:
        """Closes the cache's Key Vault client and its HTTP session. Values already cached stay readable."""
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None) -> None:
        self.close()


def _is_secret_not_found(error: HttpResponseError) -> bool:
    # Key Vault saying itself that the secret doesn't exist. Any other 404 - a proxy's page, a gateway's
    # error, a wrong host - says nothing about the secret.
    return error.status_code == 404 and getattr(error.error, "code", None) == "SecretNotFound"


def _secret_name_of(secret_id: object) -> str | None:
    # The secret's name in a Get Secret id (https://<vault>/secrets/<name>[/<version>]); None if there
    # is no id or it isn't a secret's - a key's or a certificate's id names something else.
    if not isinstance(secret_id, str):
        return None
    try:
        parts = urlsplit(secret_id)
    except ValueError:
        return None
    segments = parts.path.split("/")
    if parts.scheme.lower() != "https" or len(segments) < 3 or segments[1].lower() != "secrets" or not segments[2]:
        return None
    return segments[2]
