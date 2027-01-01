"""What a Secrets Manager client must not be: one that reads secrets where others can read or change them.

Shared by ``hkdfguard-cache-awssecretsmanager`` and ``hkdfguard-pipeline-awssecretsmanager``: both depend
on this distribution, and the writer never on the runtime cache."""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit


def check_client(client: Any) -> None:
    """Refuses a client that would read secrets over plain http from another machine, or without
    checking the server's certificate. Plain http to this machine (an emulator) is allowed. What can't
    be seen isn't refused: a client that names no endpoint, or one that isn't botocore's.

    :raises ValueError: the client's endpoint or TLS settings are refused; the endpoint isn't quoted,
        since it may hold credentials
    """
    endpoint = getattr(getattr(client, "meta", None), "endpoint_url", None)
    if isinstance(endpoint, str) and endpoint and not _is_allowed(endpoint):
        raise ValueError("The Secrets Manager client's endpoint isn't https; plain http is allowed only to this machine "
                         "(localhost or a loopback address), since anyone on the way could read the secrets.")
    # botocore keeps the verify argument only here. False is the one value that turns checking off;
    # a str names a certificate file.
    session = getattr(getattr(client, "_endpoint", None), "http_session", None)
    if getattr(session, "_verify", None) is False:
        raise ValueError("The Secrets Manager client doesn't check the server's certificate (verify=False); anyone on the way could "
                         "answer for Secrets Manager. Pass verify the path of a certificate bundle instead.")


def _is_allowed(endpoint: str) -> bool:
    try:
        parts = urlsplit(endpoint)
        host = (parts.hostname or "").lower()
        if parts.scheme.lower() != "http":
            return parts.scheme.lower() == "https" and host != ""
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:  # not a URL, or a host name other than localhost
        return False
