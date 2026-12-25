"""The Vault token a VaultClient or HashiCorpVaultSecretCache makes its requests with, handed over protected."""

from __future__ import annotations

import asyncio
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from datetime import timedelta
from typing import Self

from hkdfguard.abstractions import ArrayUtility, DataProtector, KeyRing
from hkdfguard.integration.hashicorpvault._http import decrypt_token, run_within


class VaultTokenProvider(ABC):
    """Supplies the Vault token every read is made with, protected: as the cache's token protector
    encrypted it (``token_protector.encrypt(token)``), never the token itself. Getting that token -
    logging in with AppRole, Kubernetes or a certificate, renewing it, replacing it before it expires
    - is the provider's job, not the cache's, so any auth method can sit behind the cache.
    :class:`StaticVaultToken` is a token you already hold.

    Asked once per fetch; the cache never keeps the token, and decrypts it only to put it in that
    fetch's requests. A token that isn't protected so fails the fetch. The cache waits at most its
    :attr:`~HashiCorpVaultSecretCacheOptions.timeout` for the provider; one that takes longer fails
    the fetch with ``TimeoutError``. A provider's failure fails the fetch as it is, and isn't retried:
    retrying a login is the provider's own business.
    """

    @abstractmethod
    def get_token(self) -> str:
        """The token to make the next read with, protected by the cache's token protector. Called
        by decrypt and find_max_decrypted_length's fetches, on a thread of its own."""

    async def get_token_async(self) -> str:
        """:meth:`get_token` without blocking the event loop, for decrypt_async's fetches; cancelled
        if it hasn't returned within the timeout, or the lookup that started the fetch is cancelled.
        The default runs get_token in a worker thread; a provider with an asyncio client overrides it."""
        return await asyncio.to_thread(self.get_token)


class StaticVaultToken(VaultTokenProvider):
    """A token issued elsewhere - VAULT_TOKEN, say - held only in protected form. Nothing renews or
    replaces it, so once it expires or is revoked every fetch fails with 403.

    The protected form is encrypted under the ring's key of the moment. A ring that rotates and
    retires keys (an ephemeral key, by default) would leave it undecryptable once that version
    retires, failing every request until restart; :meth:`keep_current`, or :meth:`protect` given the
    ring, has it encrypted again under each new key while the old one still decrypts.
    HashiCorpVaultSecretCache does that for a StaticVaultToken it is given; a :class:`VaultClient`
    has no ring, so for one, use them.
    """

    __slots__ = ("_on_rotated", "_protected_token", "_rotation_lock")

    def __init__(self, protected_token: str) -> None:
        """:param protected_token: the token as the cache's token protector protected it
            (``token_protector.encrypt(token)``), never the token itself; see :meth:`protect`
        :raises TypeError: ``protected_token`` is ``None``
        :raises ValueError: ``protected_token`` is empty or whitespace
        """
        if protected_token is None:
            raise TypeError("protected_token must not be None.")
        if not protected_token.strip():
            raise ValueError("The protected token must not be empty or whitespace.")
        self._protected_token = protected_token
        self._rotation_lock = threading.Lock()
        # The ring holds its rotation callback weakly: this keeps it alive exactly as long as the token.
        self._on_rotated: Callable[[int], None] | None = None

    @staticmethod
    def protect(token_protector: DataProtector, token: str, key_ring: KeyRing | None = None) -> StaticVaultToken:
        """Protects ``token`` with ``token_protector`` - the protector the cache is given - and holds
        only the result. ``token`` is a ``str``, which Python can't erase: read it from the
        environment once, here, and keep no other reference to it.

        :param key_ring: the ring ``token_protector`` is on, to keep the token encrypted under its
            current key as it rotates (:meth:`keep_current`); ``None`` to protect it once, which with a
            ring that retires keys lasts only as long as the current key
        :raises TypeError: ``token_protector`` or ``token`` is ``None``
        :raises ValueError: ``token`` is empty, or isn't printable ASCII without spaces
        """
        if token_protector is None:
            raise TypeError("token_protector must not be None.")
        if token is None:
            raise TypeError("token must not be None.")
        if not token or not all("!" <= c <= "~" for c in token):
            raise ValueError("A Vault token is printable ASCII, with no spaces.")
        result = StaticVaultToken(token_protector.encrypt(token))
        if key_ring is not None:
            result.keep_current(token_protector, key_ring)
            # A rotation between the encryption and the registration would have gone unseen.
            result._re_encrypt(token_protector)
        return result

    def keep_current(self, token_protector: DataProtector, key_ring: KeyRing) -> Self:
        """Has ``key_ring`` re-encrypt this token with ``token_protector``, a protector on that ring,
        each time a new key version becomes current - before the version it superseded can retire - so
        the token keeps decrypting for as long as the ring does. Call it as soon as the token is
        protected (for a login's :attr:`VaultResponseAuth.client_token`, on the response): a rotation
        before the call isn't seen. A later call replaces an earlier one. A re-encryption that fails
        (the token isn't protected by ``token_protector``) leaves the token as it was, so the request
        that uses it fails as it would have.

        The token is decrypted into a bytearray that is zeroed, but ``DataProtector.encrypt`` takes
        only a ``str``, so it is one for that call.

        :returns: this token
        :raises TypeError: ``token_protector`` or ``key_ring`` is ``None``
        """
        if token_protector is None:
            raise TypeError("token_protector must not be None.")
        if key_ring is None:
            raise TypeError("key_ring must not be None.")

        def on_rotated(_version: int) -> None:
            self._re_encrypt(token_protector)

        with self._rotation_lock:
            self._on_rotated = on_rotated
        key_ring.add_rotation_callback(on_rotated)
        return self

    def _re_encrypt(self, token_protector: DataProtector) -> None:
        # Quietly when it doesn't decrypt: the request that uses the token reports that.
        with self._rotation_lock:
            try:
                token, length = decrypt_token(token_protector, self._protected_token)
            except RuntimeError:
                return
            try:
                with memoryview(token) as whole, whole[:length] as held:
                    self._protected_token = token_protector.encrypt(str(held, "ascii"))
            finally:
                ArrayUtility.zero_memory(token)

    def get_token(self) -> str:
        return self._protected_token

    async def get_token_async(self) -> str:
        return self._protected_token


def get_token_within(provider: VaultTokenProvider, timeout: timedelta) -> str:
    """The protected token ``provider.get_token`` returns, asked for on a thread of its own and waited
    for at most ``timeout`` (:func:`run_within`). A provider's failure is re-raised as it is.

    :raises TimeoutError: the provider returned no token within ``timeout``
    :raises RuntimeError: the provider returned no token, or something that isn't a ``str``
    """
    token = run_within(provider.get_token, timeout, thread_name="hkdfguard-vault-token",
                       timeout_message=f"The Vault token provider returned no token within {timeout}.")
    return _require_token(token)


async def get_token_within_async(provider: VaultTokenProvider, timeout: timedelta) -> str:
    """The protected token ``provider.get_token_async`` returns, cancelled once ``timeout`` passes. A
    provider's failure - its own ``TimeoutError`` included - is re-raised as it is.

    :raises TimeoutError: the provider returned no token within ``timeout``
    :raises RuntimeError: the provider returned no token, or something that isn't a ``str``
    """
    try:
        async with asyncio.timeout(timeout.total_seconds()) as deadline:
            token = await provider.get_token_async()
    except TimeoutError:
        if not deadline.expired():
            raise
        expired = True
    else:
        expired = False
    if expired:
        raise TimeoutError(f"The Vault token provider returned no token within {timeout}.")
    return _require_token(token)


def _require_token(token: object) -> str:
    if not isinstance(token, str) or not token:
        raise RuntimeError("The Vault token provider returned no token.")
    return token
