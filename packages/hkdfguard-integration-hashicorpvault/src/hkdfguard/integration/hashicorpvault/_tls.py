"""Which certificates a Vault integration trusts Vault's to be signed by, and which it presents."""

from __future__ import annotations

import contextlib
import logging
import os
import secrets
import ssl
import sys
import tempfile
from collections.abc import Buffer, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Final

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from hkdfguard.abstractions import ArrayUtility, CryptographicError, DataProtector
from hkdfguard.integration.hashicorpvault._log import DEFAULT_LOGGER, certificate_authorities_from_environment
from hkdfguard.integration.hashicorpvault._pkcs12_protection import OID_DATA, OID_KEY_BAG, unprotected
from hkdfguard.securefile import KeyFileTrust, TrustedFile, verify_private_parent

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

PASSWORD_PURPOSE: Final = "HkdfGuard.Integration.HashiCorpVault.KeyStorePassword"  # noqa: S105 - a purpose, not a password
"""The purpose of the protector a key store's password is protected by:
``key_ring.create_protector(PASSWORD_PURPOSE)``."""


# The first four bytes of a JKS and a JCEKS key store, neither of which Python can read.
_JAVA_KEY_STORE_MAGIC: Final = (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")
_MAX_CHAIN_LENGTH: Final = 10

# What OpenSSL reads its trusted roots from in place of the system's.
_ROOT_VARIABLES: Final = ("SSL_CERT_FILE", "SSL_CERT_DIR")

# A PEM file or PKCS#12 store this size holds far more than any certificate chain and key.
_MAX_FILE_BYTES: Final = 1024 * 1024

_OID_SHROUDED_KEY_BAG: Final = bytes.fromhex("2a864886f70d010c0a0102")  # 1.2.840.113549.1.12.10.1.2
_OID_FRIENDLY_NAME: Final = bytes.fromhex("2a864886f70d010914")  # 1.2.840.113549.1.9.20


@dataclass(frozen=True, kw_only=True, slots=True)
class VaultTlsOptions:
    """Which certificates a Vault client - or the HashiCorp Vault secret cache or pipeline writer -
    trusts Vault's to be signed by, and which it presents for the cert auth method or a Vault
    requiring mutual TLS: the Python counterpart of the .NET and Java ``VaultTlsOptions``. All unset,
    the system's trust store decides. Immutable; files are read by :meth:`create_ssl_context`, when
    the integration is created.

    Certificates are PEM ("CERTIFICATE" blocks). A client key is a PEM "PRIVATE KEY" (PKCS#8), "RSA
    PRIVATE KEY" (PKCS#1) or "EC PRIVATE KEY" (SEC1) - unencrypted, as vault-client-go reads it.

    Either can instead come from a password-protected PKCS#12 key store: a trust store
    (:attr:`trust_store_file`) in place of the PEM CA certificates, a client key store
    (:attr:`client_key_store_file`) in place of the PEM client certificate and key. JKS and JCEKS
    stores are refused - Python can't read them; convert one with ``keytool -importkeystore
    -deststoretype PKCS12``. So is a store its password doesn't protect: one with no MAC, or with a
    private key in the clear (a plain keyBag). A store's password is held only protected, by a protector on the key ring
    (``key_ring.create_protector(PASSWORD_PURPOSE)``, set as :attr:`password_protector`): it is
    decrypted into a bytearray only while the store is read, and zeroed at once.

    Python's ``ssl`` module loads a client key only from a file. The key - from PEM or a key store -
    is therefore written, PEM-encrypted under a random one-time password held only in memory, to a
    temporary file only the current user can read, loaded, and deleted before
    :meth:`create_ssl_context` returns. The file never holds the key in the clear, and the one-time
    password never leaves the process.

    Every file named here - the CA certificate file, each file in the CA directory, the client
    certificate and key, and both key stores - is read through :class:`TrustedFile` with
    :attr:`file_trust`: refused unless only the operating system's administrators, and the
    principals file_trust names, could have written or replaced it and every folder above it.
    Whoever can add a CA certificate can have the client trust a server of theirs, and send it the
    Vault token. The client key and the key stores are read into a buffer zeroed once parsed.
    """

    server_certificate_file: str | os.PathLike[str] | None = None
    """A PEM file of the CA certificates Vault's certificate must chain to (VAULT_CACERT), in place
    of the system's trust store."""

    server_certificate_pem: Buffer | None = None
    """:attr:`server_certificate_file`'s content, in memory (VAULT_CACERT_BYTES)."""

    server_certificate_directory: str | os.PathLike[str] | None = None
    """A directory of PEM files of CA certificates (VAULT_CAPATH); every regular file is read."""

    client_certificate_file: str | os.PathLike[str] | None = None
    """A PEM file of the certificate, and any intermediates, presented to Vault (VAULT_CLIENT_CERT)."""

    client_certificate_pem: Buffer | None = None
    """:attr:`client_certificate_file`'s content, in memory."""

    client_certificate_key_file: str | os.PathLike[str] | None = None
    """A PEM file of the client certificate's private key (VAULT_CLIENT_KEY), unencrypted."""

    client_certificate_key_pem: Buffer | None = field(default=None, repr=False)
    """:attr:`client_certificate_key_file`'s content, in memory. The caller owns the buffer: zero it
    once the integration is created."""

    server_name: str | None = None
    """The name Vault's certificate must be issued to, and sent as SNI, in place of the address's
    host (VAULT_TLS_SERVER_NAME)."""

    insecure_skip_verify: bool = False
    """Trusts any certificate Vault presents (VAULT_SKIP_VERIFY). For development only: anyone on the
    network path can then read every token and secret."""

    trust_store_file: str | os.PathLike[str] | None = None
    """A PKCS#12 store of the CA certificates Vault's certificate must chain to, in place of the PEM
    ones. Needs :attr:`trust_store_password`."""

    trust_store_password: str | None = field(default=None, repr=False)
    """:attr:`trust_store_file`'s password, protected: :meth:`protect_password`."""

    client_key_store_file: str | os.PathLike[str] | None = None
    """A PKCS#12 store of the private key and certificate chain presented to Vault, in place of the
    PEM ones. Needs :attr:`client_key_store_password`."""

    client_key_store_password: str | None = field(default=None, repr=False)
    """:attr:`client_key_store_file`'s password, protected: :meth:`protect_password`. It unlocks the
    key too, as PKCS#12 requires."""

    client_key_store_alias: str | None = None
    """The friendly name (alias) of the key in :attr:`client_key_store_file` to present, ignoring
    case as Java's PKCS#12 key store does; ``None`` when the store holds only one private key."""

    password_protector: DataProtector | None = None
    """The protector the key store passwords were protected by:
    ``key_ring.create_protector(PASSWORD_PURPOSE)``."""

    file_trust: KeyFileTrust = KeyFileTrust.ADMINISTRATORS_ONLY
    """Who besides the operating system's administrators may have written the files named here, and
    the folders above them: :attr:`KeyFileTrust.ADMINISTRATORS_ONLY` by default. Add the account or
    group that deploys them, never the account the application runs as, except on a developer
    machine."""

    allow_environment_trust_store: bool = False
    """Lets OpenSSL's SSL_CERT_FILE and SSL_CERT_DIR replace the system's trust store, when no CA
    certificates are given here. Off, they are ignored, with a warning: whoever sets one could have
    this process trust a server of theirs, and send it the Vault token."""

    PASSWORD_PURPOSE = PASSWORD_PURPOSE

    @staticmethod
    def protect_password(password_protector: DataProtector, password: str) -> str:
        """Protects a key store's password with ``password_protector`` - a protector on the key ring,
        ``key_ring.create_protector(PASSWORD_PURPOSE)`` - for :attr:`trust_store_password` or
        :attr:`client_key_store_password`. ``password`` is a ``str``, which Python can't erase: read it
        once, here, and keep no other reference to it.

        :raises TypeError: ``password_protector`` or ``password`` is ``None``
        :raises ValueError: ``password`` is empty
        """
        if password_protector is None:
            raise TypeError("password_protector must not be None.")
        if password is None:
            raise TypeError("password must not be None.")
        if not isinstance(password, str):
            raise TypeError("password must be a str.")
        if not password:
            raise ValueError("A key store password can't be empty.")
        return password_protector.encrypt(password)

    @property
    def is_empty(self) -> bool:
        """Whether nothing is set, so the system's defaults decide."""
        return (self.server_certificate_file is None and _is_empty(self.server_certificate_pem) and self.server_certificate_directory is None
                and self.client_certificate_file is None and _is_empty(self.client_certificate_pem)
                and self.client_certificate_key_file is None and _is_empty(self.client_certificate_key_pem)
                and self.server_name is None and not self.insecure_skip_verify
                and self.trust_store_file is None and self.client_key_store_file is None and not self.allow_environment_trust_store)

    def create_ssl_context(self, logger: logging.Logger | None = None) -> ssl.SSLContext:
        """An SSLContext trusting and presenting what these options say: TLS 1.2 or later, verifying
        Vault's certificate and host name unless :attr:`insecure_skip_verify`. A connection made with
        it must send :attr:`server_name`, when set, as its ``server_hostname``. It never logs its
        session keys, whatever SSLKEYLOGFILE says.

        :param logger: where SSL_CERT_FILE and SSL_CERT_DIR being used, or ignored, is logged;
            ``None`` for the integrations' own
        :raises TypeError: an option is of the wrong type
        :raises ValueError: a certificate, key or key store can't be read, or its file isn't trusted
            (:attr:`file_trust`; the cause is the ``PermissionError``); a client certificate has no
            key or a key no certificate; a key store has no password, or one
            :attr:`password_protector` didn't protect; a key store is JKS, isn't protected by its
            password (it has no MAC, or a private key in the clear), or is combined with the PEM it
            replaces; or a client key store holds no key, or several and no alias names one
        """
        self._check_types()
        roots = None if self.insecure_skip_verify else self._server_certificates()
        context = client_context(None if roots is None else "".join(_pem(c) for c in roots),
                                 allow_environment_trust_store=self.allow_environment_trust_store, logger=logger)
        if self.insecure_skip_verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE  # NOSONAR - VAULT_SKIP_VERIFY, an explicit opt-in for development

        client = self._client_key()
        if client is not None:
            _load_client_key(context, *client)
        return context

    def _check_types(self) -> None:
        for name in ("server_certificate_file", "server_certificate_directory", "client_certificate_file", "client_certificate_key_file",
                     "trust_store_file", "client_key_store_file"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str | os.PathLike):
                raise TypeError(f"{name} must be a path.")
        for name in ("server_certificate_pem", "client_certificate_pem", "client_certificate_key_pem"):
            value = getattr(self, name)
            if value is not None and (isinstance(value, str) or not isinstance(value, Buffer)):
                raise TypeError(f"{name} must be a bytes-like object.")
        for name in ("server_name", "trust_store_password", "client_key_store_password", "client_key_store_alias"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise TypeError(f"{name} must be a str.")
        if not isinstance(self.insecure_skip_verify, bool):
            raise TypeError("insecure_skip_verify must be a bool.")
        if not isinstance(self.allow_environment_trust_store, bool):
            raise TypeError("allow_environment_trust_store must be a bool.")
        if self.password_protector is not None and not isinstance(self.password_protector, DataProtector):
            raise TypeError("password_protector must be a DataProtector.")
        if not isinstance(self.file_trust, KeyFileTrust):
            raise TypeError("file_trust must be a KeyFileTrust.")

    def _server_certificates(self) -> list[x509.Certificate] | None:
        if self.trust_store_file is not None:
            if self.server_certificate_file is not None or not _is_empty(self.server_certificate_pem) or self.server_certificate_directory is not None:
                raise ValueError("A trust store and PEM CA certificates can't be given together.")
            return self._trust_store_certificates()

        roots: list[x509.Certificate] = []
        if self.server_certificate_file is not None:
            _import_certificates(roots, self._read_certificates(self.server_certificate_file), str(self.server_certificate_file))
        elif not _is_empty(self.server_certificate_pem):
            _import_certificates(roots, bytes(memoryview(self.server_certificate_pem).cast("B")), "server_certificate_pem")  # type: ignore[arg-type]
        elif self.server_certificate_directory is not None:
            # Each file is checked with every folder above it, so the directory must be one only
            # trusted principals can add a file to.
            directory = Path(self.server_certificate_directory)
            try:
                files = sorted(f for f in directory.iterdir() if f.is_file())
            except OSError as error:
                raise ValueError(f"Could not list the CA certificates in {directory}: {error}") from error
            for file in files:
                _import_certificates(roots, self._read_certificates(file), str(file))
            # An empty list would not mean "trust nothing": ssl reads empty cadata as none given and
            # loads the system's roots, silently unpinning Vault's CA.
            if not roots:
                raise ValueError(f"The CA directory {directory} holds no certificate.")
        else:
            return None
        return roots

    def _trust_store_certificates(self) -> list[x509.Certificate]:
        assert self.trust_store_file is not None
        store = self._load_key_store(self.trust_store_file, self.trust_store_password, "trust store")
        if store.key is not None:
            raise ValueError(f"The trust store {self.trust_store_file} holds a private key: give a store of CA certificates only.")
        roots = [c.certificate for c in store.additional_certs]
        if store.cert is not None:
            roots.append(store.cert.certificate)
        if not roots:
            raise ValueError(f"The trust store {self.trust_store_file} holds no trusted certificate.")
        return roots

    def _client_key(self) -> tuple[PrivateKeyTypes, list[x509.Certificate]] | None:
        has_certificate = self.client_certificate_file is not None or not _is_empty(self.client_certificate_pem)
        has_key = self.client_certificate_key_file is not None or not _is_empty(self.client_certificate_key_pem)
        if self.client_key_store_file is not None and (has_certificate or has_key):
            raise ValueError("A client key store and a PEM client certificate or key can't be given together.")
        if has_certificate != has_key:
            raise ValueError("A client certificate and its key must be given together.")
        if self.client_key_store_file is not None:
            return self._client_key_from_store(self.client_key_store_file)
        if not has_certificate:
            return None
        return self._client_key_from_pem()

    def _client_key_from_pem(self) -> tuple[PrivateKeyTypes, list[x509.Certificate]]:
        certificate_pem = (self._read_certificates(self.client_certificate_file) if self.client_certificate_file is not None
                           else _bytes(self.client_certificate_pem))
        try:
            chain = x509.load_pem_x509_certificates(certificate_pem)
        except ValueError as error:
            raise ValueError(f"Could not read the client certificate and key: the certificate PEM holds no certificate ({error}).") from None
        if self.client_certificate_key_file is not None:
            # TrustedFile's buffer, zeroed once the key is parsed.
            key = self._read_trusted(self.client_certificate_key_file, _load_private_key)
        else:
            key = _load_private_key(memoryview(self.client_certificate_key_pem).cast("B"))  # type: ignore[arg-type]
        return key, chain

    def _client_key_from_store(self, file: str | os.PathLike[str]) -> tuple[PrivateKeyTypes, list[x509.Certificate]]:
        # The store's private key: the one named client_key_store_alias, or its only one.
        store, bags, password = self._load_key_store_keeping_password(file, self.client_key_store_password, "client key store")
        try:
            if store.key is None or store.cert is None:
                raise ValueError(f"The client key store {file} holds no private key.")
            certificates = [store.cert.certificate, *(c.certificate for c in store.additional_certs)]
            alias = self.client_key_store_alias
            if bags is not None and len(bags) > 1:
                if alias is None:
                    raise ValueError(f"The client key store {file} holds more than one private key: name the one to present with client_key_store_alias.")
                named = [bag for bag in bags if bag[0] is not None and bag[0].casefold() == alias.casefold()]
                if not named:
                    raise ValueError(f"The client key store {file} holds no private key named '{alias}'.")
                key = _decrypt_key_bag(named[0], password, file)
                leaf = _certificate_for(key, certificates, file)
            else:
                name = store.cert.friendly_name.decode("utf-8", "replace") if store.cert.friendly_name is not None else None
                if alias is not None and (name is None or name.casefold() != alias.casefold()):
                    raise ValueError(f"The client key store {file} holds no private key named '{alias}'.")
                key = store.key
                leaf = store.cert.certificate
            return key, _chain(leaf, certificates)
        finally:
            ArrayUtility.zero_memory(password)
            _zero_bags(bags)

    def _load_key_store(self, file: str | os.PathLike[str], protected_password: str | None, what: str) -> pkcs12.PKCS12KeyAndCertificates:
        store, bags, password = self._load_key_store_keeping_password(file, protected_password, what)
        ArrayUtility.zero_memory(password)
        _zero_bags(bags)
        return store

    def _load_key_store_keeping_password(self, file: str | os.PathLike[str], protected_password: str | None,
                                         what: str) -> tuple[pkcs12.PKCS12KeyAndCertificates, list[_KeyBag] | None, bytearray]:
        # Reads file through TrustedFile, unlocked with the password protected_password holds, and
        # returns it, its key bags, and the password, in bytearrays the caller zeroes. The file's
        # contents are read into a buffer zeroed once parsed.
        if not protected_password:
            raise ValueError(f"The {what} {file} needs its password, protected: VaultTlsOptions.protect_password.")
        if self.password_protector is None:
            raise ValueError(f"The {what}'s password needs the protector that protected it: set password_protector.")

        def parse(data: memoryview) -> tuple[pkcs12.PKCS12KeyAndCertificates, list[_KeyBag] | None, bytearray]:
            if data[:4].tobytes() in _JAVA_KEY_STORE_MAGIC:
                raise ValueError(f"The {what} {file} is a JKS or JCEKS key store, which Python can't read: convert it to PKCS#12 "
                                 "(keytool -importkeystore -deststoretype PKCS12).")
            password = self._decrypt_password(protected_password, what)
            try:
                # Without a MAC, or with a key in a plain keyBag, the password protects nothing.
                reason = unprotected(data)
                if reason is not None:
                    raise ValueError(f"Could not read the {what} {file}: it isn't protected by its password: {reason}")
                try:
                    store = pkcs12.load_pkcs12(data, password)  # type: ignore[arg-type]  # buffers, so they can be zeroed; cryptography reads any
                except ValueError as error:
                    # A wrong password is reported as a ValueError too.
                    raise ValueError(f"Could not read the {what} {file}: {error}") from None
                return store, _key_bags(data), password
            except BaseException:
                ArrayUtility.zero_memory(password)
                raise

        return self._read_trusted(file, parse)

    def _read_certificates(self, file: str | os.PathLike[str]) -> bytes:
        # A certificate file's contents, read through TrustedFile. Certificates aren't secret.
        return self._read_trusted(file, bytes)

    def _read_trusted[T](self, file: str | os.PathLike[str], parse: Callable[[memoryview], T]) -> T:
        # file's contents through TrustedFile with file_trust, handed to parse in a buffer zeroed
        # afterwards. Every way the file can't be read is a ValueError naming it, caused by the
        # OSError (PermissionError for an untrusted file), as create_ssl_context's other failures are.
        try:
            return TrustedFile.read_with(file, self.file_trust, _MAX_FILE_BYTES, parse)
        except OSError as error:
            raise ValueError(f"Could not read {file}: {error}") from error

    def _decrypt_password(self, protected_password: str, what: str) -> bytearray:
        # The password protected_password holds, in a bytearray exactly its length that the caller
        # zeroes. The protector's exceptions aren't chained: a parser handed an unprotected password
        # could quote it.
        assert self.password_protector is not None
        decrypted: bytearray | None = None
        length = -1
        try:
            max_length = self.password_protector.get_max_decrypted_length(protected_password)
            if max_length >= 0:
                decrypted = bytearray(max_length)
                length = self.password_protector.decrypt(protected_password, decrypted)
        except (ValueError, LookupError, CryptographicError):
            length = -1
        try:
            if decrypted is None or length < 0:
                raise _not_protected(what)
            return bytearray(memoryview(decrypted)[:length])
        finally:
            ArrayUtility.zero_memory(decrypted)


# (friendly name, bag type, the bag's DER value: an EncryptedPrivateKeyInfo or a PrivateKeyInfo,
# copied into a bytearray the caller zeroes - an unshrouded bag holds the key in the clear)
type _KeyBag = tuple[str | None, bytes, bytearray]


def _key_bags(data: memoryview) -> list[_KeyBag] | None:
    """The private key bags of a PKCS#12 store, in its unencrypted contents - where Java, OpenSSL and
    .NET put them - with their friendly names; ``None`` if the store isn't DER that can be walked.
    cryptography's reader returns only the first key, so this is how a store of several is seen.
    Each bag's value is a copy, since ``data`` is zeroed once read: zero them (:func:`_zero_bags`)."""
    bags: list[_KeyBag] = []
    try:
        pfx = _Der(data).sequence()
        pfx.integer()
        auth_safe = pfx.sequence()
        if auth_safe.oid() != OID_DATA:
            return None
        safes = _Der(auth_safe.explicit(0).octet_string()).sequence()
        while not safes.done:
            info = safes.sequence()
            if info.oid() != OID_DATA:
                continue  # encrypted contents: certificates, as these stores put them
            contents = _Der(info.explicit(0).octet_string()).sequence()
            while not contents.done:
                bag = contents.sequence()
                bag_type = bag.oid()
                if bag_type not in {OID_KEY_BAG, _OID_SHROUDED_KEY_BAG}:
                    continue
                value = bytearray(bag.explicit(0).raw())
                name = None
                if not bag.done:
                    attributes = bag.set()
                    while not attributes.done:
                        attribute = attributes.sequence()
                        if attribute.oid() == _OID_FRIENDLY_NAME:
                            name = attribute.set().bmp_string()
                bags.append((name, bag_type, value))
        return bags
    except ValueError:
        _zero_bags(bags)
        return None


def _zero_bags(bags: list[_KeyBag] | None) -> None:
    for _, _, value in bags or ():
        ArrayUtility.zero_memory(value)


class _Der:
    """Just enough of a DER reader to walk a PKCS#12 store's bags."""

    def __init__(self, data: memoryview) -> None:
        self._data = data
        self._position = 0

    @property
    def done(self) -> bool:
        return self._position >= len(self._data)

    def _next(self, tag: int | None = None) -> tuple[int, int, int]:
        # The next element's tag, and where its contents start and end; moves past it.
        data, position = self._data, self._position
        if position + 2 > len(data):
            raise ValueError("truncated")
        actual = data[position]
        length = data[position + 1]
        position += 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or count > 4 or position + count > len(data):
                raise ValueError("not DER")
            length = int.from_bytes(data[position:position + count])
            position += count
        if position + length > len(data) or (tag is not None and actual != tag):
            raise ValueError("not DER")
        self._position = position + length
        return actual, position, position + length

    def _contents(self, tag: int) -> memoryview:
        _, start, end = self._next(tag)
        return self._data[start:end]

    def sequence(self) -> _Der:
        return _Der(self._contents(0x30))

    def set(self) -> _Der:
        return _Der(self._contents(0x31))

    def explicit(self, number: int) -> _Der:
        return _Der(self._contents(0xA0 | number))

    def integer(self) -> memoryview:
        return self._contents(0x02)

    def oid(self) -> bytes:
        return self._contents(0x06).tobytes()

    def octet_string(self) -> memoryview:
        return self._contents(0x04)

    def bmp_string(self) -> str:
        return str(self._contents(0x1E), "utf-16-be")

    def raw(self) -> memoryview:
        # The next element, tag and length included.
        start = self._position
        self._next()
        return self._data[start:self._position]


def _decrypt_key_bag(bag: _KeyBag, password: bytearray, file: str | os.PathLike[str]) -> PrivateKeyTypes:
    _, bag_type, value = bag
    try:
        return serialization.load_der_private_key(value, password if bag_type == _OID_SHROUDED_KEY_BAG else None)  # type: ignore[arg-type]  # as in load_pkcs12
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError(f"Could not read the private key named '{bag[0]}' in the client key store {file}: its encryption isn't one "
                         "Python reads (PBES2 is); re-export the store, or give a store holding only that key.") from None


def _certificate_for(key: PrivateKeyTypes, certificates: list[x509.Certificate], file: str | os.PathLike[str]) -> x509.Certificate:
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    for certificate in certificates:
        if certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == public:
            return certificate
    raise ValueError(f"The client key store {file} holds no certificate for the key it names.")


def _chain(leaf: x509.Certificate, certificates: list[x509.Certificate]) -> list[x509.Certificate]:
    # leaf, then each issuer the store holds, up to (not including) a self-signed root.
    chain = [leaf]
    while len(chain) < _MAX_CHAIN_LENGTH and chain[-1].issuer != chain[-1].subject:
        issuer = next((c for c in certificates if c.subject == chain[-1].issuer and c not in chain), None)
        if issuer is None or issuer.issuer == issuer.subject:
            break
        chain.append(issuer)
    return chain


def _load_client_key(context: ssl.SSLContext, key: PrivateKeyTypes, chain: list[x509.Certificate]) -> None:
    # ssl loads a key only from a file: written PEM-encrypted under a one-time password that never
    # leaves this process, to a file only this user can read, and deleted once loaded.
    one_time = secrets.token_urlsafe(32).encode("ascii")
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(one_time))
    folder = tempfile.gettempdir()
    try:
        # From the environment (TMPDIR), so checked: in a folder others could change, they could swap the file for their own.
        verify_private_parent(os.path.join(folder, "hkdfguard"))
    except PermissionError as error:
        raise PermissionError(f"The temporary folder can't be used: {error} Set TMPDIR (TEMP on Windows) to a folder only this user can "
                              "change.") from error
    descriptor, path = tempfile.mkstemp(dir=folder, prefix="hkdfguard-vault-", suffix=".pem")
    try:
        with os.fdopen(descriptor, "wb") as file:
            for certificate in chain:
                file.write(certificate.public_bytes(serialization.Encoding.PEM))
            file.write(pem)
        try:
            context.load_cert_chain(path, password=lambda: one_time)
        except ssl.SSLError as error:
            raise ValueError(f"Could not use the client certificate and key: {error}") from None
    finally:
        with contextlib.suppress(OSError):
            os.remove(path)


def _import_certificates(roots: list[x509.Certificate], pem: bytes, source: str) -> None:
    if b"-----BEGIN CERTIFICATE-----" not in pem:
        raise ValueError(f"{source} holds no PEM-encoded certificate.")
    try:
        roots.extend(x509.load_pem_x509_certificates(pem))
    except ValueError as error:
        raise ValueError(f"Could not read the CA certificate(s) in {source}: {error}") from error


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _load_private_key(pem: memoryview) -> PrivateKeyTypes:
    try:
        return serialization.load_pem_private_key(pem, password=None)
    except TypeError:
        raise ValueError("Could not read the client certificate and key: the key is encrypted; give it unencrypted, "
                         "as vault-client-go reads it.") from None
    except (ValueError, UnsupportedAlgorithm):
        # Not chained: the parser's message could quote the key.
        raise ValueError("Could not read the client certificate and key: the key PEM holds no private key that is RSA, EC or EdDSA.") from None


def _bytes(data: Buffer | None) -> bytes:
    return b"" if data is None else bytes(memoryview(data).cast("B"))


def _is_empty(data: Buffer | None) -> bool:
    return data is None or len(memoryview(data)) == 0


def _not_protected(what: str) -> ValueError:
    return ValueError(f"The {what}'s password isn't protected by password_protector: hand over VaultTlsOptions.protect_password's result, "
                      "never the password itself.")



def client_context(roots: str | None = None, *, allow_environment_trust_store: bool = False, logger: logging.Logger | None = None) -> ssl.SSLContext:
    """The context every connection to Vault is made with, unless the caller gives one: TLS 1.2 or
    later, verifying the certificate and host name against ``roots`` (PEM), or the system's trust store.

    Unlike ``ssl.create_default_context``, nothing in the environment weakens it. SSLKEYLOGFILE, which
    that function honours, would write the keys that decrypt every token and secret to a file of the
    environment's choosing. SSL_CERT_FILE and SSL_CERT_DIR, which OpenSSL reads its roots from in place of the
    system's, are used only with ``allow_environment_trust_store``; either way it is logged.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # requires a certificate, and checks the host name
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if sys.version_info >= (3, 13):
        # As create_default_context sets from 3.13.
        context.verify_flags |= ssl.VerifyFlags.VERIFY_X509_PARTIAL_CHAIN | ssl.VerifyFlags.VERIFY_X509_STRICT
    if roots is not None:
        context.load_verify_locations(cadata=roots)
        return context

    named = [name for name in _ROOT_VARIABLES if os.environ.get(name)]
    if not named or allow_environment_trust_store:
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    else:
        _load_system_roots(context)
    if named and allow_environment_trust_store:
        certificate_authorities_from_environment(named, logger)
    elif named:
        (logger if logger is not None else DEFAULT_LOGGER).warning(
            "%s is ignored: Vault's certificate is checked against the system's trust store. Give the certificates in VaultTlsOptions, or set "
            "its allow_environment_trust_store.", " and ".join(named))
    return context


def _load_system_roots(context: ssl.SSLContext) -> None:
    # What load_default_certs loads, but for what the environment names in its place.
    if sys.platform == "win32":
        for store in ("CA", "ROOT"):
            for certificate, encoding, trust in ssl.enum_certificates(store):
                if encoding == "x509_asn" and (trust is True or ssl.Purpose.SERVER_AUTH.oid in trust):
                    with contextlib.suppress(ssl.SSLError):  # one OpenSSL can't read, as load_default_certs skips it
                        context.load_verify_locations(cadata=certificate)
    paths = ssl.get_default_verify_paths()
    file = paths.openssl_cafile if os.path.isfile(paths.openssl_cafile) else None
    directory = paths.openssl_capath if os.path.isdir(paths.openssl_capath) else None
    if file is not None or directory is not None:
        context.load_verify_locations(file, directory)


def check_tls_options(ssl_context: object, tls: object) -> None:
    """Refuses an ``ssl_context`` or ``tls`` of the wrong type, or both together: each says how to
    connect, so one would silently override the other.

    :raises TypeError: ``ssl_context`` isn't an ``ssl.SSLContext`` or ``tls`` a :class:`VaultTlsOptions`
    :raises ValueError: both are given, or ``ssl_context`` writes its session keys to a file
    """
    if ssl_context is not None and not isinstance(ssl_context, ssl.SSLContext):
        raise TypeError("ssl_context must be an ssl.SSLContext.")
    if tls is not None and not isinstance(tls, VaultTlsOptions):
        raise TypeError("tls must be VaultTlsOptions.")
    if ssl_context is not None and tls is not None:
        raise ValueError("ssl_context and tls can't be given together: set the TLS settings with one or the other.")
    # ssl.create_default_context sets it from SSLKEYLOGFILE without a word. The caller's context isn't changed for them.
    if ssl_context is not None and ssl_context.keylog_filename is not None:
        raise ValueError("ssl_context writes its session keys to a file (keylog_filename, which ssl.create_default_context sets from "
                         "SSLKEYLOGFILE), and whoever reads it can decrypt every token and secret. Set its keylog_filename to None.")
