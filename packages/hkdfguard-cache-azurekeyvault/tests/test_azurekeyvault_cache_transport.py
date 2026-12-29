"""AzureKeyVaultSecretCache's connections over real TLS, to a server on this machine."""

from __future__ import annotations

import ipaddress
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from azure.core.credentials import AccessToken
from azure.core.exceptions import HttpResponseError, ServiceRequestError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cache.azurekeyvault import AzureKeyVaultSecretCache
from hkdfguard.cache.azurekeyvault._transport import KeyVaultTransport
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider, KeyRing


class Credential:
    def get_token(self, *scopes: str, **kwargs: object) -> AccessToken:
        return AccessToken("token", 4_102_444_800)


class Server:
    def __init__(self, folder: Path) -> None:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
        now = datetime.now(UTC)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .sign(key, hashes.SHA256()))
        self.certificate = folder / "server.pem"
        self.certificate.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_file = folder / "server.key"
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.requests = requests = list[str]()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requests.append(self.path)
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.http = HTTPServer(("127.0.0.1", 0), Handler)
        self.http.handle_error = lambda *_: None  # type: ignore[method-assign]  # a refused handshake
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.certificate, key_file)
        self.http.socket = context.wrap_socket(self.http.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.http.server_port}"


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Server]:
    running = Server(tmp_path)
    thread = threading.Thread(target=running.http.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    yield running
    running.http.shutdown()
    thread.join()
    running.http.server_close()


@pytest.fixture
def key_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(path))
    for variable in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(variable, raising=False)
    return path


def read(url: str, **options: object) -> None:
    with KeyRing(DefaultFormatProvider()) as ring:
        ring.add(1, DataEncryptionKey(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)))
        with AzureKeyVaultSecretCache(url, Credential(), ring, client_options={"retry_total": 0, **options}) as cache:
            cache.decrypt("item", bytearray(16))


def test_a_connection_never_logs_its_keys_where_the_environment_says(server: Server, key_log: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(server.certificate))
    with pytest.raises(HttpResponseError):
        read(server.url, use_env_settings=True)  # for the CA alone
    assert server.requests  # it did connect
    # Python writes a comment to the file when it is opened; every key is a line of its own.
    assert not key_log.exists() or all(line.startswith("#") for line in key_log.read_text().splitlines())


def test_a_server_the_trust_store_doesnt_vouch_for_is_still_refused(server: Server, key_log: Path) -> None:
    with pytest.raises(ServiceRequestError, match="CERTIFICATE_VERIFY_FAILED"):
        read(server.url)
    assert server.requests == []


def test_a_proxys_connections_dont_log_theirs_either(key_log: Path) -> None:
    with KeyVaultTransport() as transport:
        adapter = transport.session.get_adapter("https://kv1.vault.azure.net/")
        for proxy in ("http://proxy.example:3128", "https://proxy.example:3128"):
            manager = adapter.proxy_manager_for(proxy)
            assert manager.connection_pool_kw["ssl_context"].keylog_filename is None
            assert manager is adapter.proxy_manager_for(proxy)
        assert manager.proxy_config.ssl_context.keylog_filename is None
