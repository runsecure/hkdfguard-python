"""What a sealed export wrote, read back from its folder."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from hkdfguard.cryptoprovider.pipelineagent._errors import PipelineAgentError
from hkdfguard.cryptoprovider.pipelineagent._tool import printable

_FORMAT: Final = "hkdfguard-pipeline-manifest-v1"
"""The one manifest.json format this package reads."""

_MAX_MANIFEST_LENGTH: Final = 64 << 20
"""It lists every value's name and every host."""


@dataclass(frozen=True, slots=True)
class SealedHost:
    """One host's envelope."""

    name: str
    """The host's name in the hosts file."""

    envelope_file: Path
    """The full path of its envelope, for ``hkdfguard wrap --dek-envelope-file``."""

    message_file: Path | None
    """What an outside signer signs, or :attr:`mu_file` instead; ``None`` in a signed release."""

    mu_file: Path | None
    """What an outside signer signs, or :attr:`message_file` instead; ``None`` in a signed release."""

    delivery_key_id: str
    """The fingerprint of the delivery key the envelope is sealed to."""

    envelope_id: str
    """The envelope's own identifier, which the host's audit log records."""

    created_at: datetime
    """When the envelope was sealed, in UTC."""

    expires_at: datetime
    """When the host stops accepting it, in UTC."""


@dataclass(frozen=True, slots=True)
class Release:
    """What :meth:`PipelineAgent.export_sealed` made. None of it is secret."""

    folder: Path
    """The full path of the folder it is in."""

    manifest_file: Path
    """The full path of its ``manifest.json``."""

    signer_fingerprint: str
    """The signer's, as the hosts pin it: 64 hex digits."""

    signed: bool
    """False when the envelopes still need the signature of ``signer_public_key_file``'s owner."""

    hosts: tuple[SealedHost, ...]
    """The hosts file's, in its order."""


def read_release(folder: Path, *, signed: bool) -> Release:
    """Reads back what the tool wrote in ``folder``, and checks each envelope it names is there.

    :raises PipelineAgentError: it can't be used
    """
    try:
        return _read(folder, signed)
    except (OSError, ValueError, OverflowError, RecursionError) as error:
        raise PipelineAgentError("The DEK was sealed and the agent has ended, but its release can't be used; "
                                 f"start again with a new agent: {error}") from error


def _read(folder: Path, signed: bool) -> Release:
    path = folder / "manifest.json"
    with path.open("rb") as file:
        text = file.read(_MAX_MANIFEST_LENGTH + 1)
    if len(text) > _MAX_MANIFEST_LENGTH:
        raise ValueError(f"manifest.json is over {_MAX_MANIFEST_LENGTH} bytes.")
    manifest = json.loads(text)
    if not isinstance(manifest, dict) or manifest.get("format") != _FORMAT:
        raise ValueError(f"manifest.json isn't in the format {_FORMAT}.")
    hosts = manifest.get("hosts")
    if manifest.get("mode") != "sealed" or manifest.get("signed") is not signed or not isinstance(hosts, list) or not hosts:
        raise ValueError("manifest.json doesn't describe the export asked for.")
    return Release(folder, path, _text(manifest, "signer_fingerprint"), signed, tuple(_host(folder, host, signed) for host in hosts))


def _host(folder: Path, entry: object, signed: bool) -> SealedHost:
    if not isinstance(entry, dict):
        raise ValueError("manifest.json has a host that isn't an object.")
    name = _text(entry, "name")
    # The tool allows a host only a plain name; anything else would lead out of the folder.
    if name in ("", ".", "..") or "/" in name or "\0" in name:
        raise ValueError(f"manifest.json names a host '{printable(name[:100])}'.")
    own = folder / "hosts" / name
    envelope = _present(own / "dek.envelope")
    message = None if signed else _present(own / "dek.message")
    mu = None if signed else _present(own / "dek.mu")
    return SealedHost(name, envelope, message, mu, _text(entry, "delivery_key_id"), _text(entry, "envelope_id"),
                      _time(entry, "created_at"), _time(entry, "expires_at"))


def _present(path: Path) -> Path:
    status = os.lstat(path)
    if not stat.S_ISREG(status.st_mode) or status.st_size == 0:
        raise ValueError(f"{path} isn't a file with something in it.")
    return path


def _text(entry: Mapping[str, Any], name: str) -> str:
    value = entry.get(name)
    if not isinstance(value, str):
        raise ValueError(f"manifest.json has no text '{name}' where it should.")
    return value


def _time(entry: Mapping[str, Any], name: str) -> datetime:
    value = entry.get(name)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"manifest.json has no time '{name}' where it should.")
    return datetime.fromtimestamp(value, UTC)
