"""The Vault client's logger, and the log event raised from more than one module."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Final

DEFAULT_LOGGER: Final = logging.getLogger("hkdfguard.integration.hashicorpvault")
"""Where the Vault integrations log when given no logger of their own."""

EVENT_ID_KEY: Final = "event.id"
EVENT_NAME_KEY: Final = "event.name"
"""The record attributes each entry's event id and name are under, as ``HkdfGuardLog``'s are: 1
``Retrying``, 2 ``FollowingRedirect``, 3 ``CertificateVerificationSkipped``, 4
``CertificateAuthoritiesFromEnvironment``, .NET's Vault client's own."""


def certificate_authorities_from_environment(variables: Sequence[str], logger: logging.Logger | None = None) -> None:
    """Warns that the environment chose whose certificate is accepted as Vault's: whoever can set
    ``variables`` can stand in for it. Only their names are logged."""
    (logger if logger is not None else DEFAULT_LOGGER).warning(
        "The certificate authorities trusted to vouch for Vault come from the environment (%s), not from the operating system or the application.",
        ", ".join(variables), extra={EVENT_ID_KEY: 4, EVENT_NAME_KEY: "CertificateAuthoritiesFromEnvironment"})
