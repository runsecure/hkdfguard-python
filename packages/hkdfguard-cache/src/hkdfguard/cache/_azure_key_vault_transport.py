"""The HTTP transport of the SecretClient that ``hkdfguard-cache-azurekeyvault`` and
``hkdfguard-pipeline-azurekeyvault`` each make: azure-core's, without TLS key logging.

Here because both depend on this distribution, and the writer never on the runtime cache. Only they
import it: they require the Azure SDK, which this distribution doesn't."""

from __future__ import annotations

import ssl
from typing import Any

from azure.core.pipeline.transport import RequestsTransport

# requests and urllib3 are what RequestsTransport is made of.
from requests.adapters import HTTPAdapter
from urllib3.util.ssl_ import create_urllib3_context


class KeyVaultTransport(RequestsTransport):  # type: ignore[misc]  # azure-core exports it lazily, so it has no type
    """azure-core's ``RequestsTransport``, whose connections never write their session keys to the
    file ``SSLKEYLOGFILE`` names, as urllib3 has them do: whoever reads that file, and can see the
    traffic, can decrypt the bearer token and every secret."""

    def open(self) -> None:
        super().open()  # makes the session, on the first call
        mounted = self.session.get_adapter("https://")
        if not isinstance(mounted, _HttpsAdapter):
            self.session.mount("https://", _HttpsAdapter(max_retries=mounted.max_retries))


class _HttpsAdapter(HTTPAdapter):
    def __init__(self, **kwargs: Any) -> None:
        self._context = _context()  # first: the base's __init__ calls init_poolmanager
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        super().init_poolmanager(*args, **{**kwargs, "ssl_context": self._context})

    def proxy_manager_for(self, proxy: str, **kwargs: Any) -> Any:
        if proxy not in self.proxy_manager:
            kwargs["ssl_context"] = self._context
            if proxy.lower().startswith("https:"):
                kwargs["proxy_ssl_context"] = _context()  # for the connection to the proxy itself
        return super().proxy_manager_for(proxy, **kwargs)

    def build_connection_pool_key_attributes(self, *args: Any, **kwargs: Any) -> tuple[dict[str, Any], dict[str, Any]]:
        # requests 2.32.0 to 2.32.2 name a context of their own for each request, over the manager's.
        host, pool = super().build_connection_pool_key_attributes(*args, **kwargs)
        return host, {**pool, "ssl_context": self._context}


def _context() -> ssl.SSLContext:
    """The context urllib3 would make, its key log off. requests gives it the certificates to trust,
    and has them checked, when it connects."""
    context = create_urllib3_context()
    if context.keylog_filename is not None:
        context.keylog_filename = None  # type: ignore[assignment]
    return context
