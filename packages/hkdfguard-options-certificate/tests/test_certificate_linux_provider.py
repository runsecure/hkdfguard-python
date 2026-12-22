"""A Linux OpenSSL provider key: the key file Python's ssl module reads through the provider's
decoder, and - with HKDFGUARD_TEST_OPENSSL_PROVIDER=<provider>, HKDFGUARD_TEST_OPENSSL_PROVIDER_KEY_URI
and HKDFGUARD_TEST_OPENSSL_PROVIDER_CERTIFICATE set - a real TLS handshake through it, signed by the
TPM or the token. Run under a Python linked against the system's OpenSSL 3, with the provider's own
configuration (TPM2OPENSSL_TCTI, PKCS11_PROVIDER_MODULE...) in the environment."""

from __future__ import annotations

import base64
import os
import ssl
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from certificate_test_support import ec_key, handshake, loader, pem, self_signed
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from hkdfguard.options.certificate import (
    CertificateOptions,
    CertificateOptionsLoader,
    InvalidCertificateFileError,
    LinuxOpenSslProviderOptions,
    UnsupportedCertificateError,
    _der,
    _openssl_provider,
)
from hkdfguard.options.certificate._openssl_provider import pkcs11_uri_pem
from hkdfguard_test_support import current_user_trust, trusted_directory


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """pytest's tmp_path, overridden: a folder TrustedFile accepts under current_user_trust, as the
    loader the tests use trusts."""
    with trusted_directory() as directory:
        yield directory


def test_a_pkcs11_uri_is_written_as_pkcs11_providers_uri_pem() -> None:
    text = pkcs11_uri_pem("pkcs11:token=hkdfguard;object=tls;type=private").decode("ascii")
    assert text.startswith("-----BEGIN PKCS#11 PROVIDER URI-----\n")
    assert text.endswith("-----END PKCS#11 PROVIDER URI-----\n")
    body = base64.b64decode("".join(text.splitlines()[1:-1]))
    description, uri = _der.sequence(_der.read(body), "uri", 2, 2)
    assert (description.tag, bytes(description.contents)) == (0x1A, b"PKCS#11 Provider URI v1.0")
    assert (uri.tag, bytes(uri.contents)) == (_der.UTF8_STRING, b"pkcs11:token=hkdfguard;object=tls;type=private")


def test_a_provider_key_this_python_cant_reach_is_refused_at_load_time(tmp_path: Path) -> None:
    # On Windows and macOS there is no /proc/self/maps; a Linux Python with OpenSSL built in (as
    # python-build-standalone's is) has no shared libcrypto; a system Python without the provider, or
    # with this garbage key file, can't decode it: each is refused when the certificate is loaded.
    certificate = tmp_path / "tls.crt"
    certificate.write_bytes(pem(self_signed(ec_key())))
    key = tmp_path / "tls.key"
    key.write_bytes(b"-----BEGIN TSS2 PRIVATE KEY-----\nAAAA\n-----END TSS2 PRIVATE KEY-----\n")
    options = CertificateOptions(linux=LinuxOpenSslProviderOptions("tpm2", str(key), str(certificate)))
    with pytest.raises(UnsupportedCertificateError):
        loader(platform="linux").load(options)


TSS2_BODY = base64.b64encode(bytes(range(256)) * 2)  # no TPM's key, but shaped as PEM wants: base64 in 64-character lines
TSS2_KEY = (b"-----BEGIN TSS2 PRIVATE KEY-----\n" + b"\n".join(TSS2_BODY[i:i + 64] for i in range(0, len(TSS2_BODY), 64))
            + b"\n-----END TSS2 PRIVATE KEY-----\n")


class _Opened:
    """What ssl was asked to open, in place of a provider this test can't count on: the key file's
    path, its contents at the time, and the password callback."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[tuple[str, bytes, object]] = []
        calls = self.calls

        def load_cert_chain(context: ssl.SSLContext, certfile: str, keyfile: str, password: object = None) -> None:
            calls.append((keyfile, Path(keyfile).read_bytes(), password))

        monkeypatch.setattr(_openssl_provider, "ensure_loaded", lambda provider: None)
        monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", load_cert_chain)


def _provider_options(tmp_path: Path, provider: str, key_uri: str) -> CertificateOptions:
    certificate = tmp_path / "tls.crt"
    certificate.write_bytes(pem(self_signed(ec_key())))
    return CertificateOptions(linux=LinuxOpenSslProviderOptions(provider, key_uri, str(certificate)))


def test_ssl_reads_a_vetted_copy_of_the_tpm2_key_and_is_never_given_a_password(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = tmp_path / "tls.key"
    key.write_bytes(b"A comment before the block is left behind.\n" + TSS2_KEY.replace(b"\n", b"\r\n"))
    opened = _Opened(monkeypatch)
    with loader(platform="linux").load(_provider_options(tmp_path, "tpm2", "file:" + str(key))) as loaded:
        loaded.create_ssl_context(ssl.Purpose.CLIENT_AUTH)
    assert len(opened.calls) == 2  # once at load time, once for the context
    for key_file, contents, password in opened.calls:
        # Not the configured path - which could change after TrustedFile checked it - but a copy in
        # the private directory, holding the one block re-encoded; removed once ssl has read it.
        assert key_file != str(key)
        assert os.path.basename(key_file) == "key.pem"
        assert not os.path.exists(key_file)
        assert contents == TSS2_KEY
        assert callable(password)
        with pytest.raises(UnsupportedCertificateError, match="isn't read from a terminal"):
            password()


def test_a_pkcs11_uri_whose_scheme_is_in_capitals_is_still_written_as_a_uri(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened = _Opened(monkeypatch)
    loader(platform="linux").load(_provider_options(tmp_path, "pkcs11", "PKCS11:token=t;object=k")).close()
    [(key_file, contents, password)] = opened.calls
    assert os.path.basename(key_file) == "key-uri.pem"
    assert contents == pkcs11_uri_pem("PKCS11:token=t;object=k")
    assert callable(password)


@pytest.mark.parametrize(("contents", "labels"), [
    (pem(self_signed(ec_key())).replace(b"CERTIFICATE", b"PRIVATE KEY"), "PRIVATE KEY"),  # a plain key the default decoder would take
    (b"-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n", "EC PRIVATE KEY"),
    (TSS2_KEY + TSS2_KEY, "TSS2 PRIVATE KEY, TSS2 PRIVATE KEY"),
    (TSS2_KEY + b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "TSS2 PRIVATE KEY, PRIVATE KEY"),
    (TSS2_KEY.replace(b"KEY-----\n", b"KEY-----\nProc-Type: 4,ENCRYPTED\n\n", 1), "TSS2 PRIVATE KEY"),
    (b"not a PEM file at all", "none"),
])
def test_a_tpm2_key_file_must_hold_one_tss2_private_key_and_nothing_else(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, contents: bytes,
                                                                          labels: str) -> None:
    key = tmp_path / "tls.key"
    key.write_bytes(contents)
    opened = _Opened(monkeypatch)
    with pytest.raises(InvalidCertificateFileError, match="must hold one TSS2 PRIVATE KEY PEM block") as raised:
        loader(platform="linux").load(_provider_options(tmp_path, "tpm2", str(key)))
    assert str(raised.value).endswith(f"its PEM blocks are: {labels}.")
    assert opened.calls == []


def test_an_empty_tss2_key_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = tmp_path / "tls.key"
    key.write_bytes(b"-----BEGIN TSS2 PRIVATE KEY-----\n-----END TSS2 PRIVATE KEY-----\n")
    opened = _Opened(monkeypatch)
    with pytest.raises(InvalidCertificateFileError, match="empty"):
        loader(platform="linux").load(_provider_options(tmp_path, "tpm2", str(key)))
    assert opened.calls == []


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_a_tpm2_key_file_others_may_rewrite_is_refused_before_ssl_sees_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = tmp_path / "tls.key"
    key.write_bytes(TSS2_KEY)
    key.chmod(0o666)
    opened = _Opened(monkeypatch)
    with pytest.raises(PermissionError):
        loader(platform="linux").load(_provider_options(tmp_path, "tpm2", str(key)))
    assert opened.calls == []


def _real_options(require_private_key: bool = True) -> CertificateOptions:
    provider = os.environ.get("HKDFGUARD_TEST_OPENSSL_PROVIDER")
    if not provider:
        pytest.skip("set HKDFGUARD_TEST_OPENSSL_PROVIDER, HKDFGUARD_TEST_OPENSSL_PROVIDER_KEY_URI and "
                    "HKDFGUARD_TEST_OPENSSL_PROVIDER_CERTIFICATE to reach a real provider key")
    return CertificateOptions(linux=LinuxOpenSslProviderOptions(provider, os.environ["HKDFGUARD_TEST_OPENSSL_PROVIDER_KEY_URI"],
                                                                os.environ["HKDFGUARD_TEST_OPENSSL_PROVIDER_CERTIFICATE"]),
                              require_private_key=require_private_key)


def test_a_real_provider_key_serves_a_tls_handshake() -> None:
    with CertificateOptionsLoader(file_trust=current_user_trust()).load(_real_options()) as loaded:
        assert loaded.has_private_key
        assert loaded.key_location == f"the OpenSSL provider '{os.environ['HKDFGUARD_TEST_OPENSSL_PROVIDER']}'"
        with CertificateOptionsLoader(file_trust=current_user_trust()).load(_real_options(require_private_key=False)) as trusted:
            client = trusted.create_ssl_context(ssl.Purpose.SERVER_AUTH)
        client.check_hostname = False  # the test certificate names whatever the provisioning script gave it
        for _ in range(2):  # each context opens the key through the provider again
            assert handshake(loaded.create_ssl_context(ssl.Purpose.CLIENT_AUTH), client, None) == loaded.der
        with pytest.raises(UnsupportedCertificateError, match="create_ssl_context"):
            loaded.sign(b"x", hashes.SHA256(), padding.PKCS1v15())
