"""VaultTlsOptions: PEM and PKCS#12 trust and client keys, against a mutual-TLS server on loopback."""

from __future__ import annotations

import datetime
import ipaddress
import os
import shutil
import ssl
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from hkdfguard.abstractions import AeadAlgorithm, ArrayUtility, DataProtector
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.integration.hashicorpvault import VaultClientOptions, VaultTlsOptions, _pkcs12_protection, _tls
from hkdfguard.integration.hashicorpvault._http import VaultConnector
from hkdfguard.securefile import FileTooLargeError, KeyFileTrust
from hkdfguard_test_support import current_user_trust, trusted_directory

PASSWORD = "store-password"

# --- Certificates and stores ----------------------------------------------------------------------


@dataclass
class Issued:
    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate

    @property
    def certificate_pem(self) -> bytes:
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    @property
    def key_pem(self) -> bytes:
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def issue(name: str, issuer: Issued | None = None, *, ca: bool = False, dns: str | None = None) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.certificate.subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               # Python 3.13's strict verification (VERIFY_X509_STRICT) requires both identifiers.
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((issuer.key if issuer else key).public_key()), critical=False))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                                      key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False,
                                                      decipher_only=False), critical=True)
    if dns is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(dns), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
                                                                    if dns == "localhost" else [x509.DNSName(dns)]), critical=False)
    return Issued(key, builder.sign(issuer.key if issuer else key, hashes.SHA256()))


@dataclass
class Pki:
    ca: Issued
    server: Issued
    named_server: Issued
    client: Issued
    directory: Path

    def write(self, name: str, data: bytes) -> Path:
        path = self.directory / name
        path.write_bytes(data)
        return path

    def key_store(self, name: str = "vault-client", password: str = PASSWORD) -> Path:
        data = pkcs12.serialize_key_and_certificates(name.encode(), self.client.key, self.client.certificate, [self.ca.certificate],
                                                     serialization.BestAvailableEncryption(password.encode()))
        return self.write(f"client-{name}.p12", data)

    def trust_store(self, password: str = PASSWORD) -> Path:
        cas = [pkcs12.PKCS12Certificate(self.ca.certificate, b"ca")]
        data = pkcs12.serialize_java_truststore(cas, serialization.BestAvailableEncryption(password.encode())) if hasattr(
            pkcs12, "serialize_java_truststore") else pkcs12.serialize_key_and_certificates(None, None, None, cas,
                                                                                           serialization.BestAvailableEncryption(password.encode()))
        return self.write("trust.p12", data)


@pytest.fixture(scope="module")
def pki() -> Iterator[Pki]:
    """The test's certificates and keys, and a folder TrustedFile accepts under current_user_trust
    (and refuses under KeyFileTrust.ADMINISTRATORS_ONLY, unless the tests run as root) to write them to."""
    ca = issue("Test CA", ca=True)
    with trusted_directory() as directory:
        yield Pki(ca, issue("localhost", ca, dns="localhost"), issue("vault.test", ca, dns="vault.test"), issue("vault-client", ca), directory)


def trusted(**options: Any) -> VaultTlsOptions:
    """VaultTlsOptions trusting the account running the tests to have written its files."""
    return VaultTlsOptions(file_trust=current_user_trust(), **options)


@pytest.fixture
def protector() -> Iterator[DataProtector]:
    ring = DefaultKeyRing(DefaultFormatProvider())
    ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
    yield ring.create_protector(VaultTlsOptions.PASSWORD_PURPOSE)
    ring.close()


# --- A mutual-TLS server ---------------------------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        peer = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else None
        subject: dict[str, Any] = {name: value for rdn in peer["subject"] for name, value in rdn} if peer else {}  # type: ignore[str-unpack]  # typeshed types a subject loosely
        body = str(subject.get("commonName", "anonymous")).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class TlsServer:
    def __init__(self, pki: Pki, certificate: Issued, *, require_client: bool) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cert_file = pki.write(f"server-{certificate.certificate.serial_number}.pem", certificate.certificate_pem + certificate.key_pem)
        context.load_cert_chain(cert_file)
        if require_client:
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cadata=pki.ca.certificate_pem.decode())
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def servers(pki: Pki) -> Iterator[Callable[..., TlsServer]]:
    started: list[TlsServer] = []

    def start(certificate: Issued | None = None, *, require_client: bool = True) -> TlsServer:
        server = TlsServer(pki, certificate or pki.server, require_client=require_client)
        started.append(server)
        return server

    yield start
    for server in started:
        server.close()


def get(server: TlsServer, tls: VaultTlsOptions, host: str = "127.0.0.1") -> str:
    connection = VaultConnector(True, host, server.port, timedelta(seconds=5), tls=tls).connect()
    try:
        connection.request("GET", "/v1/sys/health")
        return connection.getresponse().read().decode()
    finally:
        connection.close()


def chain(error: BaseException) -> list[BaseException]:
    found: list[BaseException] = []
    current: BaseException | None = error
    while current is not None:
        found.append(current)
        current = current.__cause__ or current.__context__
    return found


# --- Tests ------------------------------------------------------------------------------------------


def test_nothing_set_is_empty_and_is_the_systems_defaults() -> None:
    options = trusted()
    assert options.is_empty
    context = options.create_ssl_context()
    assert context.check_hostname
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("field", ["server_certificate_file", "server_certificate_directory", "client_certificate_file", "client_certificate_key_file",
                                   "trust_store_file", "client_key_store_file"])
def test_any_file_makes_it_not_empty(field: str) -> None:
    assert not VaultTlsOptions(**{field: "x"}).is_empty  # type: ignore[arg-type]


def test_pem_ca_and_client_certificate_authenticate_both_ways(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    server = servers()
    tls = trusted(server_certificate_file=pki.write("ca.pem", pki.ca.certificate_pem),
                          client_certificate_file=pki.write("client.pem", pki.client.certificate_pem),
                          client_certificate_key_file=pki.write("client.key", pki.client.key_pem))
    assert get(server, tls) == "vault-client"


def test_pem_in_memory_authenticates_both_ways(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    server = servers()
    tls = trusted(server_certificate_pem=pki.ca.certificate_pem, client_certificate_pem=pki.client.certificate_pem,
                          client_certificate_key_pem=bytearray(pki.client.key_pem))
    assert get(server, tls) == "vault-client"


def test_a_ca_directory_is_read(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    directory = pki.directory / "cas"
    directory.mkdir(exist_ok=True)
    (directory / "ca.pem").write_bytes(pki.ca.certificate_pem)
    assert get(servers(require_client=False), trusted(server_certificate_directory=directory)) == "anonymous"


def test_an_empty_ca_directory_is_refused_rather_than_trusting_the_systems_roots(tmp_path: Path) -> None:
    (tmp_path / "subfolder").mkdir()  # only regular files are read
    with pytest.raises(ValueError, match="holds no certificate"):
        trusted(server_certificate_directory=tmp_path).create_ssl_context()


def test_pkcs12_stores_authenticate_both_ways(pki: Pki, servers: Callable[..., TlsServer], protector: DataProtector) -> None:
    server = servers()
    password = VaultTlsOptions.protect_password(protector, PASSWORD)
    tls = trusted(trust_store_file=pki.trust_store(), trust_store_password=password, client_key_store_file=pki.key_store(),
                          client_key_store_password=password, password_protector=protector)
    assert get(server, tls) == "vault-client"


def test_the_client_key_store_alias_is_matched_ignoring_case(pki: Pki, servers: Callable[..., TlsServer], protector: DataProtector) -> None:
    server = servers()
    password = VaultTlsOptions.protect_password(protector, PASSWORD)
    tls = trusted(server_certificate_pem=pki.ca.certificate_pem, client_key_store_file=pki.key_store("Vault-Client"),
                          client_key_store_password=password, client_key_store_alias="vault-CLIENT", password_protector=protector)
    assert get(server, tls) == "vault-client"


def test_an_alias_the_store_doesnt_hold_is_refused(pki: Pki, protector: DataProtector) -> None:
    tls = trusted(client_key_store_file=pki.key_store(), client_key_store_password=VaultTlsOptions.protect_password(protector, PASSWORD),
                          client_key_store_alias="other", password_protector=protector)
    with pytest.raises(ValueError, match="no private key named 'other'"):
        tls.create_ssl_context()


@pytest.mark.skipif(shutil.which("keytool") is None, reason="keytool makes the store of two keys cryptography can't")
def test_a_store_of_several_keys_needs_an_alias_and_presents_the_one_it_names(pki: Pki, protector: DataProtector,
                                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    store = pki.directory / "two.p12"
    store.unlink(missing_ok=True)
    keytool = shutil.which("keytool")
    assert keytool is not None
    # RSA, not EC: keytool before JDK 15 writes ecdsa-with-SHA256 with NULL parameters, which RFC 5758
    # forbids and cryptography refuses before the loader ever counts the keys.
    for alias in ("first", "second"):
        subprocess.run([keytool, "-genkeypair", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048", "-dname", f"CN={alias}",
                        "-storetype", "PKCS12", "-keystore", str(store), "-storepass", PASSWORD, "-validity", "2"], check=True, capture_output=True)
    password = VaultTlsOptions.protect_password(protector, PASSWORD)
    with pytest.raises(ValueError, match="more than one private key"):
        trusted(client_key_store_file=store, client_key_store_password=password, password_protector=protector).create_ssl_context()

    presented: list[str] = []
    real = _tls._load_client_key
    def recording(context: ssl.SSLContext, key: Any, chain: list[x509.Certificate]) -> None:
        presented.append(chain[0].subject.rfc4514_string())
        real(context, key, chain)

    monkeypatch.setattr(_tls, "_load_client_key", recording)
    trusted(client_key_store_file=store, client_key_store_password=password, client_key_store_alias="SECOND",
                    password_protector=protector).create_ssl_context()
    assert presented == ["CN=second"]


def test_a_store_without_its_password_or_protector_is_refused(pki: Pki, protector: DataProtector) -> None:
    with pytest.raises(ValueError, match="needs its password"):
        trusted(client_key_store_file=pki.key_store(), password_protector=protector).create_ssl_context()
    with pytest.raises(ValueError, match="set password_protector"):
        trusted(trust_store_file=pki.trust_store(), trust_store_password="protected").create_ssl_context()


def test_an_unprotected_password_is_refused_without_quoting_or_chaining(pki: Pki, protector: DataProtector) -> None:
    tls = trusted(client_key_store_file=pki.key_store(), client_key_store_password=PASSWORD, password_protector=protector)
    with pytest.raises(ValueError, match="isn't protected") as raised:
        tls.create_ssl_context()
    assert PASSWORD not in str(raised.value)
    assert chain(raised.value) == [raised.value]


def test_a_password_protected_for_another_purpose_is_refused(pki: Pki, protector: DataProtector) -> None:
    ring = DefaultKeyRing(DefaultFormatProvider())
    ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
    try:
        other = ring.create_protector("another purpose").encrypt(PASSWORD)
    finally:
        ring.close()
    with pytest.raises(ValueError, match="isn't protected"):
        trusted(client_key_store_file=pki.key_store(), client_key_store_password=other, password_protector=protector).create_ssl_context()


def test_a_wrong_password_is_refused(pki: Pki, protector: DataProtector) -> None:
    tls = trusted(client_key_store_file=pki.key_store(), client_key_store_password=VaultTlsOptions.protect_password(protector, "wrong"),
                          password_protector=protector)
    with pytest.raises(ValueError, match="Could not read the client key store"):
        tls.create_ssl_context()


def test_a_password_is_decrypted_only_while_the_store_is_read_and_zeroed(pki: Pki, protector: DataProtector, monkeypatch: pytest.MonkeyPatch) -> None:
    decrypted: list[bytearray] = []
    original = pkcs12.load_pkcs12

    def recording(data: bytes, password: Any, *args: Any) -> Any:
        decrypted.append(password)
        assert bytes(password) == PASSWORD.encode()
        return original(data, password, *args)

    monkeypatch.setattr(pkcs12, "load_pkcs12", recording)
    trusted(client_key_store_file=pki.key_store(), client_key_store_password=VaultTlsOptions.protect_password(protector, PASSWORD),
                    password_protector=protector).create_ssl_context()
    assert decrypted
    assert all(isinstance(p, bytearray) and not any(p) for p in decrypted)


def test_the_client_key_reaches_ssl_only_encrypted_and_its_file_is_deleted(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    removed: dict[str, bytes] = {}
    real_remove = os.remove

    def remove(path: str) -> None:
        removed[path] = Path(path).read_bytes()
        real_remove(path)

    monkeypatch.setattr(os, "remove", remove)
    trusted(client_certificate_pem=pki.client.certificate_pem, client_certificate_key_pem=pki.client.key_pem).create_ssl_context()
    assert len(removed) == 1
    path, content = next(iter(removed.items()))
    assert not Path(path).exists()
    assert b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in content
    assert pki.client.key_pem not in content


def test_a_jks_store_is_refused_with_how_to_convert_it(pki: Pki, protector: DataProtector) -> None:
    store = pki.write("store.jks", b"\xfe\xed\xfe\xed" + bytes(60))
    tls = trusted(trust_store_file=store, trust_store_password=VaultTlsOptions.protect_password(protector, PASSWORD), password_protector=protector)
    with pytest.raises(ValueError, match=r"JKS or JCEKS.*-deststoretype PKCS12"):
        tls.create_ssl_context()


def test_a_store_its_password_does_not_protect_is_refused(pki: Pki, protector: DataProtector) -> None:
    password = VaultTlsOptions.protect_password(protector, PASSWORD)
    protected = pki.key_store().read_bytes()
    no_mac = pki.write("no-mac.p12", without_mac(protected))
    plain_key = pki.write("plain-key.p12", pkcs12.serialize_key_and_certificates(b"x", pki.client.key, pki.client.certificate, None,
                                                                                serialization.NoEncryption()))
    for store, reason in ((no_mac, "it has no MAC, so"), (plain_key, r"it holds a private key in the clear \(a keyBag\)")):
        for tls, what in (
            (trusted(client_key_store_file=store, client_key_store_password=password, password_protector=protector), "client key store"),
            (trusted(trust_store_file=store, trust_store_password=password, password_protector=protector), "trust store"),
        ):
            with pytest.raises(ValueError, match=f"^Could not read the {what} .*: it isn't protected by its password: {reason}"):
                tls.create_ssl_context()


# --- Pkcs12 protection ------------------------------------------------------------------------------

DATA = "2a864886f70d010701"
ENCRYPTED_DATA = "2a864886f70d010706"
SIGNED_DATA = "2a864886f70d010702"
KEY_BAG = "2a864886f70d010c0a0101"
SHROUDED_KEY_BAG = "2a864886f70d010c0a0102"
SAFE_CONTENTS_BAG = "2a864886f70d010c0a0106"


def tlv(tag: int, *contents: bytes) -> bytes:
    body = b"".join(contents)
    length = bytes([len(body)]) if len(body) < 0x80 else b"\x82" + len(body).to_bytes(2)
    return bytes([tag]) + length + body


def indefinite(tag: int, *contents: bytes) -> bytes:
    return bytes([tag, 0x80]) + b"".join(contents) + b"\0\0"


def without_mac(pfx: bytes) -> bytes:
    contents, _ = _pkcs12_protection._expect(memoryview(pfx), 0x30)
    _, after_version = _pkcs12_protection._expect(contents, 0x02)
    _, mac = _pkcs12_protection._expect(after_version, 0x30)
    return tlv(0x30, bytes(contents[:len(contents) - len(mac)]))


def bag(oid: str, value: bytes = b"\x30\x00") -> bytes:
    return tlv(0x30, tlv(0x06, bytes.fromhex(oid)), tlv(0xA0, value))


def nested(depth: int, inner: bytes) -> bytes:
    for _ in range(depth):
        inner = bag(SAFE_CONTENTS_BAG, tlv(0x30, inner))
    return inner


def content_info(oid: str, content: bytes) -> bytes:
    return tlv(0x30, tlv(0x06, bytes.fromhex(oid)), tlv(0xA0, content))


def store_of(*bags: bytes, safe_type: str = DATA, auth_type: str = DATA, version: int = 3, mac: bytes = b"\x30\x00") -> bytes:
    safe = content_info(safe_type, tlv(0x04, tlv(0x30, *bags)))
    return tlv(0x30, tlv(0x02, bytes([version])), content_info(auth_type, tlv(0x04, tlv(0x30, safe))), mac)


@pytest.mark.parametrize(("pfx", "reason"), [
    (store_of(bag(SHROUDED_KEY_BAG)), None),
    (store_of(nested(8, bag(SHROUDED_KEY_BAG))), None),
    (store_of(bag(KEY_BAG), safe_type=ENCRYPTED_DATA), None),  # the safe itself is encrypted
    (store_of(bag(KEY_BAG)), "a keyBag"),
    (store_of(bag(SHROUDED_KEY_BAG), bag(KEY_BAG)), "a keyBag"),
    (store_of(nested(1, bag(KEY_BAG))), "a keyBag"),
    (store_of(nested(8, bag(KEY_BAG))), "a keyBag"),
    (store_of(nested(9, bag(KEY_BAG))), "nested too deeply"),
    (store_of(bag(SHROUDED_KEY_BAG), mac=b""), "no MAC"),
    (store_of(bag(SHROUDED_KEY_BAG), auth_type=SIGNED_DATA), "signed with a key"),
    (store_of(version=1), "version 3"),
    (store_of(bag(KEY_BAG))[:-10], "isn't a PKCS#12 file"),
    (b"", "isn't a PKCS#12 file"),
    (b"\x30\x80" * 100, "isn't a PKCS#12 file"),
    (b"not a store", "isn't a PKCS#12 file"),
])
def test_unprotected_says_why_a_password_protects_nothing(pfx: bytes, reason: str | None) -> None:
    found = _pkcs12_protection.unprotected(memoryview(pfx))
    assert found is None if reason is None else found is not None and reason in found


@pytest.mark.parametrize("oid", [KEY_BAG, SHROUDED_KEY_BAG])
def test_unprotected_reads_ber_and_zeroes_what_it_copies(monkeypatch: pytest.MonkeyPatch, oid: str) -> None:
    # As some exporters write: indefinite lengths, and OCTET STRINGs in pieces.
    zeroed: list[bytearray] = []
    real = ArrayUtility.zero_memory

    def recording(buffer: Any) -> None:
        assert any(buffer)
        real(buffer)
        zeroed.append(buffer)

    monkeypatch.setattr(ArrayUtility, "zero_memory", recording)

    def pieces(contents: bytes) -> bytes:
        return indefinite(0x24, tlv(0x04, contents[:7]), indefinite(0x24, tlv(0x04, contents[7:])))

    def info(contents: bytes) -> bytes:
        return indefinite(0x30, tlv(0x06, bytes.fromhex(DATA)), indefinite(0xA0, pieces(contents)))

    safe = indefinite(0x30, bag(oid))
    pfx = indefinite(0x30, b"\x02\x01\x03", info(indefinite(0x30, info(safe))), b"\x30\x00")
    found = _pkcs12_protection.unprotected(memoryview(pfx))
    assert (found is not None and "a keyBag" in found) if oid == KEY_BAG else found is None
    assert len(zeroed) == 2
    assert not any(any(buffer) for buffer in zeroed)


def test_a_trust_store_holding_a_key_is_refused(pki: Pki, protector: DataProtector) -> None:
    tls = trusted(trust_store_file=pki.key_store(), trust_store_password=VaultTlsOptions.protect_password(protector, PASSWORD),
                          password_protector=protector)
    with pytest.raises(ValueError, match="holds a private key"):
        tls.create_ssl_context()


@pytest.mark.parametrize(("make", "match"), [
    (lambda p, s: trusted(trust_store_file=s, server_certificate_pem=p.ca.certificate_pem), "trust store and PEM"),
    (lambda p, s: trusted(client_key_store_file=s, client_certificate_pem=p.client.certificate_pem), "client key store and a PEM"),
    (lambda p, s: trusted(client_certificate_pem=p.client.certificate_pem), "must be given together"),
    (lambda p, s: trusted(client_certificate_key_pem=p.client.key_pem), "must be given together"),
    (lambda p, s: trusted(server_certificate_pem=b"not a certificate"), "no PEM-encoded certificate"),
    (lambda p, s: trusted(server_certificate_file=s.parent / "missing.pem"), "Could not read"),
])
def test_conflicting_or_unreadable_settings_are_refused(pki: Pki, make: Callable[[Pki, Path], VaultTlsOptions], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        make(pki, pki.key_store()).create_ssl_context()


def test_an_encrypted_or_missing_client_key_is_refused_without_quoting_it(pki: Pki) -> None:
    encrypted = pki.client.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"pw"))
    with pytest.raises(ValueError, match="encrypted"):
        trusted(client_certificate_pem=pki.client.certificate_pem, client_certificate_key_pem=encrypted).create_ssl_context()
    with pytest.raises(ValueError, match="no private key") as raised:
        trusted(client_certificate_pem=pki.client.certificate_pem, client_certificate_key_pem=b"garbage").create_ssl_context()
    assert raised.value.__cause__ is None


def test_options_of_the_wrong_type_are_refused() -> None:
    with pytest.raises(TypeError, match="server_certificate_file"):
        VaultTlsOptions(server_certificate_file=1).create_ssl_context()  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="server_certificate_pem"):
        VaultTlsOptions(server_certificate_pem="pem").create_ssl_context()  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="password_protector"):
        VaultTlsOptions(password_protector="p").create_ssl_context()  # type: ignore[arg-type]


def test_an_untrusted_server_is_refused(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    server = servers(require_client=False)
    with pytest.raises(ssl.SSLCertVerificationError):
        get(server, trusted(server_certificate_pem=issue("Other CA", ca=True).certificate_pem))


def test_the_server_name_replaces_the_host_for_verification(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    server = servers(pki.named_server, require_client=False)
    with pytest.raises(ssl.SSLCertVerificationError):
        get(server, trusted(server_certificate_pem=pki.ca.certificate_pem))
    assert get(server, trusted(server_certificate_pem=pki.ca.certificate_pem, server_name="vault.test")) == "anonymous"


def test_a_restriction_made_to_a_used_context_applies_to_the_next_request(pki: Pki, servers: Callable[..., TlsServer]) -> None:
    # L5 in .NET: a handler's TLS settings are copied at its first request, so a CA applied to a used
    # handler was silently ignored. A connector opens a connection per request from the context, and
    # Python reads the context's settings at each handshake, so a later restriction applies at once.
    server = servers(pki.named_server, require_client=False)
    context = ssl.create_default_context(cadata=pki.ca.certificate_pem.decode())
    context.check_hostname = False
    connector = VaultConnector(True, "127.0.0.1", server.port, timedelta(seconds=5), ssl_context=context)

    def request() -> str:
        connection = connector.connect()
        try:
            connection.request("GET", "/v1/sys/health")
            return connection.getresponse().read().decode()
        finally:
            connection.close()

    assert request() == "anonymous"
    context.check_hostname = True
    with pytest.raises(ssl.SSLCertVerificationError):
        request()


def test_tls_options_never_apply_to_a_context_the_caller_holds(pki: Pki) -> None:
    # Nor is there a used context for VaultTlsOptions to be applied to: it builds a new one for each
    # connector, and refuses to be given with one.
    tls = trusted(server_certificate_pem=pki.ca.certificate_pem)
    first, second = (VaultConnector(True, "127.0.0.1", 8200, timedelta(seconds=5), tls=tls).ssl_context for _ in range(2))
    assert first is not None and second is not None and first is not second
    with pytest.raises(ValueError, match="can't be given together"):
        VaultConnector(True, "127.0.0.1", 8200, timedelta(seconds=5), ssl.create_default_context(), tls)


def test_insecure_skip_verify_trusts_any_certificate(servers: Callable[..., TlsServer]) -> None:
    server = servers(require_client=False)
    assert get(server, trusted(insecure_skip_verify=True)) == "anonymous"


def test_protect_password_refuses_nothing_to_protect(protector: DataProtector) -> None:
    with pytest.raises(ValueError, match="empty"):
        VaultTlsOptions.protect_password(protector, "")
    with pytest.raises(TypeError):
        VaultTlsOptions.protect_password(None, PASSWORD)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        VaultTlsOptions.protect_password(protector, None)  # type: ignore[arg-type]
    assert VaultTlsOptions.protect_password(protector, PASSWORD) != PASSWORD


def test_the_repr_holds_no_password_or_key(pki: Pki) -> None:
    text = repr(trusted(client_key_store_password="protected-value", client_certificate_key_pem=pki.client.key_pem))
    assert "protected-value" not in text
    assert "PRIVATE KEY" not in text


# --- Files read through TrustedFile (L2) ----------------------------------------------------------


def every_tls_file(pki: Pki, protector: DataProtector) -> list[dict[str, Any]]:
    """Options naming each file VaultTlsOptions reads, one at a time."""
    cas = pki.directory / "cas"
    cas.mkdir(exist_ok=True)
    (cas / "ca.pem").write_bytes(pki.ca.certificate_pem)
    password = VaultTlsOptions.protect_password(protector, PASSWORD)
    return [
        {"server_certificate_file": pki.write("ca.pem", pki.ca.certificate_pem)},
        {"server_certificate_directory": cas},
        {"client_certificate_file": pki.write("client.pem", pki.client.certificate_pem), "client_certificate_key_pem": pki.client.key_pem},
        {"client_certificate_pem": pki.client.certificate_pem, "client_certificate_key_file": pki.write("client.key", pki.client.key_pem)},
        {"trust_store_file": pki.trust_store(), "trust_store_password": password, "password_protector": protector},
        {"client_key_store_file": pki.key_store(), "client_key_store_password": password, "password_protector": protector},
    ]


@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="Running as root, whose files are trusted.")
def test_every_tls_file_is_refused_unless_its_writer_is_trusted(pki: Pki, protector: DataProtector) -> None:
    # Whoever can write a CA file can have the client trust a server of theirs, and send it the token.
    for options in every_tls_file(pki, protector):
        with pytest.raises(ValueError, match="Could not read") as refused:
            VaultTlsOptions(**options).create_ssl_context()
        assert isinstance(refused.value.__cause__, PermissionError), options

        with pytest.raises(ValueError, match="Could not read"):
            VaultTlsOptions(file_trust=KeyFileTrust.ADMINISTRATORS_ONLY, **options).create_ssl_context()
        VaultTlsOptions(file_trust=current_user_trust(), **options).create_ssl_context()


def test_a_tls_file_over_a_mebibyte_is_refused(pki: Pki) -> None:
    large = pki.write("large.pem", pki.ca.certificate_pem + b"\n" * (1024 * 1024))
    with pytest.raises(ValueError, match="Could not read") as refused:
        trusted(server_certificate_file=large).create_ssl_context()
    assert isinstance(refused.value.__cause__, FileTooLargeError)


def test_a_client_key_file_is_read_into_a_buffer_zeroed_once_parsed(pki: Pki, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[memoryview] = []
    real = _tls._load_private_key

    def recording(pem: memoryview) -> Any:
        seen.append(pem.obj)  # type: ignore[arg-type]  # the buffer TrustedFile read into
        return real(pem)

    monkeypatch.setattr(_tls, "_load_private_key", recording)
    trusted(client_certificate_pem=pki.client.certificate_pem, client_certificate_key_file=pki.write("client.key", pki.client.key_pem)).create_ssl_context()
    assert len(seen) == 1
    assert not any(seen[0])


def test_the_key_bags_of_a_key_store_are_zeroed_once_read(pki: Pki, protector: DataProtector, monkeypatch: pytest.MonkeyPatch) -> None:
    bags: list[Any] = []
    real = _tls._key_bags

    def recording(data: memoryview) -> Any:
        found = real(data)
        bags.extend(found or ())
        return found

    monkeypatch.setattr(_tls, "_key_bags", recording)
    trusted(client_key_store_file=pki.key_store(), client_key_store_password=VaultTlsOptions.protect_password(protector, PASSWORD),
            password_protector=protector).create_ssl_context()
    assert bags
    assert all(not any(value) for _, _, value in bags)


def test_file_trust_of_the_wrong_type_is_refused() -> None:
    with pytest.raises(TypeError, match="file_trust"):
        VaultTlsOptions(file_trust="everyone").create_ssl_context()  # type: ignore[arg-type]


def test_the_environment_s_tls_files_are_read_with_the_trust_given(pki: Pki) -> None:
    environ = {"VAULT_CACERT": str(pki.write("ca.pem", pki.ca.certificate_pem))}

    default = VaultClientOptions.from_environment(environ=environ, allow_ca_from_environment=True)
    assert default.tls is not None and default.tls.file_trust == KeyFileTrust.ADMINISTRATORS_ONLY

    options = VaultClientOptions.from_environment(environ=environ, tls_file_trust=current_user_trust(), allow_ca_from_environment=True)
    assert options.tls is not None and options.tls.file_trust == current_user_trust()
    options.tls.create_ssl_context()

    with pytest.raises(TypeError, match="tls_file_trust"):
        VaultClientOptions.from_environment(environ=environ, tls_file_trust="everyone")  # type: ignore[arg-type]
