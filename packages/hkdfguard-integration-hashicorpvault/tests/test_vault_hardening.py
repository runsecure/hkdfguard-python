"""What nothing in the environment, a name server or a hostile answer may do to a Vault connection."""

from __future__ import annotations

import json
import socket
import ssl
import tempfile
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.abstractions import DataProtector
from hkdfguard.integration.hashicorpvault import (
    VaultClient,
    VaultClientOptions,
    VaultJsonError,
    VaultRedirectError,
    VaultRequestOptions,
    VaultResponseError,
    VaultRetryOptions,
    VaultTlsOptions,
    api_base,
    check_secret_path_after_mount,
    check_secrets_mount_path,
    is_allowed_secret_path_after_mount,
)
from hkdfguard.integration.hashicorpvault import _json as vault_json
from hkdfguard.integration.hashicorpvault import _tls as vault_tls
from hkdfguard.integration.hashicorpvault._client import _Target
from hkdfguard.integration.hashicorpvault._connection import is_loopback_address
from hkdfguard.integration.hashicorpvault._errors import MAX_ERROR_BODY_LENGTH
from hkdfguard.integration.hashicorpvault._http import VaultConnector, exchange
from hkdfguard.integration.hashicorpvault._tls import client_context
from vault_client_test_support import DROP, Answer, FakeVault, MakeClient, Tls

NO_WAITS = VaultRetryOptions(retry_wait_min=timedelta(0), retry_wait_max=timedelta(0), replay_writes=True)

# --- Session keys and trusted roots -------------------------------------------------------------


def test_no_connection_logs_its_session_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tls: Tls, protector: DataProtector) -> None:
    keys = tmp_path / "keys.log"
    monkeypatch.setenv("SSLKEYLOGFILE", str(keys))
    assert ssl.create_default_context().keylog_filename == str(keys)  # what it would have been

    assert client_context().keylog_filename is None
    assert VaultTlsOptions(server_name="vault").create_ssl_context().keylog_filename is None
    vault = FakeVault(tls.server_context)
    try:
        with VaultClient(protector, VaultClientOptions(address=vault.address, tls=VaultTlsOptions(server_certificate_pem=tls.ca_pem))) as client:
            assert client.read("secret/data/a") is not None
    finally:
        vault.close()
    assert not keys.exists() or b"TRAFFIC_SECRET" not in keys.read_bytes()


def test_a_connection_with_no_tls_options_logs_no_session_keys(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, make_client: MakeClient) -> None:
    monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "keys.log"))
    direct = VaultConnector(True, "vault.example.com", None, timedelta(seconds=3)).ssl_context
    # An http address's client has no context of its own, so one is made for an https redirect.
    redirected = make_client()._connector_for(_Target(True, "vault.example.com", None, "/v1/a")).ssl_context
    for context in (direct, redirected):
        assert context is not None and context.keylog_filename is None


def test_a_context_given_that_logs_its_session_keys_is_refused(tmp_path: Path, protector: DataProtector) -> None:
    context = ssl.create_default_context()
    context.keylog_filename = str(tmp_path / "keys.log")
    with pytest.raises(ValueError, match="keylog_filename"):
        VaultClient(protector, VaultClientOptions(ssl_context=context))
    context.keylog_filename = None  # type: ignore[assignment]
    VaultClient(protector, VaultClientOptions(ssl_context=context)).close()


def test_the_context_verifies_as_the_default_one_does() -> None:
    context, default = client_context(), ssl.create_default_context()
    assert context.check_hostname and context.verify_mode is ssl.CERT_REQUIRED
    assert context.verify_flags == default.verify_flags
    assert context.minimum_version is ssl.TLSVersion.TLSv1_2
    assert context.cert_store_stats() == default.cert_store_stats()


@pytest.mark.parametrize("variable", ["SSL_CERT_FILE", "SSL_CERT_DIR"])
def test_the_environment_replaces_the_trust_store_only_when_allowed_and_either_way_says_so(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tls: Tls, variable: str, caplog: pytest.LogCaptureFixture) -> None:
    planted = tmp_path / "ca.pem"
    planted.write_bytes(tls.ca_pem)
    system = client_context().cert_store_stats()
    monkeypatch.setenv(variable, str(planted if variable == "SSL_CERT_FILE" else tmp_path))

    ignoring = client_context()
    assert all("Test CA" not in str(certificate["subject"]) for certificate in ignoring.get_ca_certs())
    assert ignoring.cert_store_stats() == system
    assert [f"{variable} is ignored" in record.getMessage() for record in caplog.records] == [True]

    caplog.clear()
    allowing = VaultTlsOptions(allow_environment_trust_store=True).create_ssl_context()
    if variable == "SSL_CERT_FILE":  # a directory's are read only as they are needed
        assert any("Test CA" in str(certificate["subject"]) for certificate in allowing.get_ca_certs())
    [warning] = caplog.records
    assert (getattr(warning, "event.id", None), getattr(warning, "event.name", None)) == (4, "CertificateAuthoritiesFromEnvironment")
    assert f"({variable})" in warning.getMessage() and str(tmp_path) not in warning.getMessage()


def test_a_client_key_isnt_written_where_others_could_swap_it(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def refuse(path: str) -> str:
        raise PermissionError(f"{path} is shared")

    monkeypatch.setattr(vault_tls, "verify_private_parent", refuse)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    from cryptography.hazmat.primitives.asymmetric import ec

    with pytest.raises(PermissionError, match=r"The temporary folder can't be used: .*TMPDIR"):
        vault_tls._load_client_key(client_context(), ec.generate_private_key(ec.SECP256R1()), [])
    assert list(tmp_path.iterdir()) == []


# --- Plain http ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("address", "expected"), [("127.0.0.1", True), ("127.9.9.9", True), ("::1", True), ("::ffff:127.0.0.1", True),
                                                   ("10.0.0.1", False), ("::ffff:10.0.0.1", False), ("fe80::1%en0", False), ("", False)])
def test_loopback_addresses(address: str, expected: bool) -> None:
    assert is_loopback_address(address) is expected


def _elsewhere(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    # Every connection really reaches the fake, but says it reached another machine, as one to a name
    # that has come to resolve elsewhere would.
    sent: list[bytes] = []

    class Elsewhere(socket.socket):
        def getpeername(self) -> Any:
            return ("192.0.2.7", 8200)

        def sendall(self, data: Any, *_: Any) -> None:
            sent.append(bytes(data))
            super().sendall(data)

    def connect(address: Any, timeout: Any = None, source_address: Any = None, **_: Any) -> socket.socket:
        sock = Elsewhere(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect(address)
        return sock

    monkeypatch.setattr(socket, "create_connection", connect)
    return sent


def test_plain_http_is_sent_only_where_it_connected_to_loopback(vault: FakeVault, make_client: MakeClient, monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _elsewhere(monkeypatch)
    with pytest.raises(ValueError, match=r"192\.0\.2\.7, which isn't a loopback address: nothing was sent"):
        make_client().read("secret/data/a")
    connector = VaultConnector(False, "127.0.0.1", vault.port, timedelta(seconds=5))
    with (pytest.raises(ValueError, match="nothing was sent"),
          exchange(connector, "GET", "/v1/secret/data/a", None, timedelta(seconds=5))):
        pass
    assert sent == [] and vault.requests == []

    make_client(allow_unencrypted_http=True).read("secret/data/a")
    assert len(vault.requests) == 1


def test_require_https_refuses_loopback_http_too(vault: FakeVault, protector: DataProtector, tls: Tls) -> None:
    with pytest.raises(ValueError, match="must be https: require_https"):
        api_base("http://127.0.0.1:8200", require_https=True)
    with pytest.raises(ValueError, match="must be https: require_https"):
        VaultClient(protector, VaultClientOptions(address=vault.address, require_https=True))
    with pytest.raises(ValueError, match="can't both be set"):
        VaultClient(protector, VaultClientOptions(require_https=True, allow_unencrypted_http=True))
    with pytest.raises(TypeError, match="require_https"):
        VaultClient(protector, VaultClientOptions(require_https="yes"))  # type: ignore[arg-type]

    secure = FakeVault(tls.server_context)
    try:
        secure.then(307, Location=f"{vault.address}/v1/secret/data/a")
        options = VaultClientOptions(address=secure.address, require_https=True, follow_redirects=True, redirect_hosts=["127.0.0.1"],
                                     tls=VaultTlsOptions(server_certificate_pem=tls.ca_pem))
        with VaultClient(protector, options) as client, pytest.raises(VaultRedirectError):
            client.read("secret/data/a")
    finally:
        secure.close()
    assert vault.requests == []


# --- Vault's own API ----------------------------------------------------------------------------


@pytest.mark.parametrize("mount_path", ["sys", "SYS", "auth/token", "identity", "/sys/", "%73ys"])
def test_a_mount_path_starting_in_vaults_own_api_is_always_refused(mount_path: str) -> None:
    for allow in (False, True):
        with pytest.raises(ValueError, match="which is Vault's own API and never where"):
            check_secrets_mount_path(mount_path, allow_reserved_nested_segments=allow)


@pytest.mark.parametrize("mount_path", ["admin/sys", "a/b/Auth", "admin/identity/x", "admin%2Fsys"])
def test_a_mount_path_in_a_namespaces_own_api_is_refused_unless_allowed(mount_path: str) -> None:
    with pytest.raises(ValueError, match="under a namespace"):
        check_secrets_mount_path(mount_path)
    check_secrets_mount_path(mount_path, allow_reserved_nested_segments=True)


def test_ordinary_paths_are_allowed() -> None:
    for path in ("secret", "kv/team-a", "system", "team/sys-db", "\u017fys"):
        check_secrets_mount_path(path)
        check_secret_path_after_mount(path)
    assert not is_allowed_secret_path_after_mount("team/sys/policies/acl/x")
    assert is_allowed_secret_path_after_mount("team/sys/policies/acl/x", allow_reserved_nested_segments=True)
    with pytest.raises(ValueError, match="Vault's own API"):
        check_secret_path_after_mount("sys%2Fpolicies")


def test_the_generated_methods_reach_only_secrets_engines(vault: FakeVault, make_client: MakeClient) -> None:
    client = make_client()
    for mount_path in ("sys", "admin/sys", "auth"):
        with pytest.raises(ValueError, match="Vault's own API"):
            client.secrets.kv_v1_read("policies/acl/x", options=VaultRequestOptions(mount_path=mount_path))
        with pytest.raises(ValueError, match="Vault's own API"):
            client.secrets.transit_read_key("k", options=VaultRequestOptions(mount_path=mount_path))
    with pytest.raises(ValueError, match="Vault's own API"):
        client.secrets.kv_v1_read("sys/policies/acl/x", options=VaultRequestOptions(mount_path="admin"))
    assert vault.requests == []

    # KV version 2 puts "data" between them, and an engine really mounted there can be named.
    client.secrets.kv_v2_read("sys/a", options=VaultRequestOptions(mount_path="team"))
    client.secrets.kv_v1_read("sys/a", options=VaultRequestOptions(mount_path="team/sys", allow_reserved_mount_segments=True))
    assert [request.target for request in vault.requests] == ["/v1/team/data/sys%2Fa", "/v1/team%2Fsys/sys%2Fa"]


# --- Hostile answers ----------------------------------------------------------------------------


@pytest.mark.parametrize("member", ["auth", "wrap_info"])
def test_the_value_limit_covers_every_member_of_a_response(vault: FakeVault, make_client: MakeClient, monkeypatch: pytest.MonkeyPatch,
                                                           member: str) -> None:
    monkeypatch.setattr(vault_json, "MAX_JSON_VALUES", 100)
    monkeypatch.setattr(vault_json.JsonBudget.__init__, "__defaults__", (100,))
    fields = {f"m{i}": [0] * 60 for i in range(2)}
    vault.then(200, json.dumps({member: fields}))
    with pytest.raises(VaultJsonError, match="more than 100 JSON values"):
        make_client().read("auth/x/login")
    # Shared: neither member is over the limit alone.
    vault.then(200, json.dumps({"data": {"m": [0] * 60}, member: {"m": [0] * 60}}))
    with pytest.raises(VaultJsonError, match="more than 100 JSON values"):
        make_client().read("auth/x/login")


@pytest.mark.parametrize("body", [
    '{"data":{"m":[' + "0," * 4_000_000 + "0]}}",
    '{"x":[' + "0," * 4_000_000 + '0],"data":{}}',
    '{"data":{"m":"' + "\\n" * 5_000_000 + '"}}',
    '{"data":{"m":' + " " * 15_000_000 + "0}}",
    '{"data":{"m":' + "1" * 15_000_000 + "}}",
], ids=["values", "skipped", "escapes", "whitespace", "digits"])
def test_parsing_an_answer_counts_against_the_timeout(vault: FakeVault, make_client: MakeClient, body: str) -> None:
    vault.then(200, body)
    client = make_client(request_timeout=timedelta(seconds=0.4))
    started = time.monotonic()
    with pytest.raises(TimeoutError, match="Vault didn't answer"):
        client.read("secret/data/a")
    assert time.monotonic() - started < 5


@pytest.mark.parametrize("body", [
    '{"errors":[' + "0," * 4_000_000 + "0]}",
    '{"x":[' + "0," * 4_000_000 + '0],"errors":["listed too late"]}',
    '{"errors":["' + "\\n" * 5_000_000 + '"]}',
    " " * 15_000_000,
], ids=["values", "skipped", "escapes", "whitespace"])
def test_a_long_refusal_is_cut_not_parsed_past_the_timeout(vault: FakeVault, make_client: MakeClient, body: str) -> None:
    vault.then(403, body)
    client = make_client(request_timeout=timedelta(seconds=1))
    started = time.monotonic()
    with pytest.raises(VaultResponseError, match="403 Forbidden") as raised:
        client.read("secret/data/a")
    assert time.monotonic() - started < 1
    assert raised.value.errors == []
    assert raised.value.raw_response_bytes == body[:MAX_ERROR_BODY_LENGTH].encode()


def test_a_refusals_errors_are_read_up_to_the_limit(vault: FakeVault, make_client: MakeClient) -> None:
    longest = "x" * (MAX_ERROR_BODY_LENGTH - len('{"errors":[""]}'))
    vault.then(403, f'{{"errors":["{longest}"]}}').then(403, f'{{"errors":["{longest}x"]}}')
    client = make_client()
    for errors in ([longest], []):
        with pytest.raises(VaultResponseError) as raised:
            client.read("secret/data/a")
        assert raised.value.errors == errors


def test_a_refusal_longer_than_any_response_may_be_still_says_what_it_refused(vault: FakeVault, make_client: MakeClient,
                                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(VaultClient, "MAX_RESPONSE_LENGTH", 64)
    vault.then(403, '{"errors":["permission denied"]}' + " " * 100)
    with pytest.raises(VaultResponseError, match="403 Forbidden: permission denied"):
        make_client().read("a")


@pytest.mark.parametrize("method", ["read", "list", "delete", "write"])
def test_a_wrapped_request_is_never_repeated_once_vault_may_have_acted_on_it(vault: FakeVault, make_client: MakeClient, method: str) -> None:
    def call(client: VaultClient) -> object:
        options = VaultRequestOptions(response_wrapping_ttl=timedelta(minutes=5))
        return client.write("secret/data/a", {}, options) if method == "write" else getattr(client, method)("secret/data/a", options)

    vault.queued = [lambda _: DROP]
    with pytest.raises(Exception, match=r"."):
        call(make_client(retry=NO_WAITS))
    assert len(vault.requests) == 1

    vault.requests.clear()
    vault.then(500)
    with pytest.raises(VaultResponseError):
        call(make_client(retry=NO_WAITS))
    assert len(vault.requests) == 1

    # Turned away before it was acted on, it is safe to repeat.
    vault.requests.clear()
    vault.then(429)
    vault.respond = lambda _: Answer(200, '{"data":{}}')
    call(make_client(retry=NO_WAITS))
    assert len(vault.requests) == 2


def test_wrapping_set_on_the_client_counts_too(vault: FakeVault, make_client: MakeClient) -> None:
    client = make_client(retry=NO_WAITS)
    client.set_response_wrapping(timedelta(minutes=5))
    vault.then(502)
    with pytest.raises(VaultResponseError):
        client.read("secret/data/a")
    assert len(vault.requests) == 1
