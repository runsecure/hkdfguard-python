"""NativeCryptoProviderFactory against the installed native library and the provisioned test service
(native-integration-v1 §14.4): key files, native ephemeral keys, and rings over both, end to end.

The library keeps a key file's session until its idle timeout, and a process may hold only the
policy's ``[session] max_sessions`` (by default 8) at once, so the key files that open come from the
process-wide pool every package's native tests share (``hkdfguard_test_support.shared_key_file``): a
fresh DEK, the vectors' DEK and a pipeline's DEK under each algorithm, and one release's key file. Every other key file
here is refused before a session opens."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, MutableMapping, Sequence
from pathlib import Path

import pytest
from hkdfguard.abstractions import (
    AeadAlgorithm,
    AeadValue,
    AuthenticationTagMismatchError,
    CryptographicError,
    CryptoProvider,
    DataProtector,
    EncryptionLimitReachedError,
    EphemeralKeyStorage,
    InvalidKeyFileError,
    ProtectedConfigurationPurpose,
)
from hkdfguard.cache import FilePerSecretCache
from hkdfguard.cryptoprovider.managed import PipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider, KeyRing, KeyRingBuilder
from hkdfguard.native import NativeCryptoProvider, NativeCryptoProviderFactory
from hkdfguard.native._errors import OUTSIDE_ROOTS_ADVICE, policy_setting
from hkdfguard.native.interop import NativeStatus
from hkdfguard.pipeline import SecretPipelineWriter, SecretRequest
from hkdfguard_test_support import (
    UNPROVISIONED_SERVICE,
    current_user_sid,
    current_user_trust,
    key_file_directory,
    native_test_service,
    new_key_file,
    new_pre_094_key_file,
    other_service,
    outside_key_roots_directory,
    require_wrapped_keys,
    shared_fresh_key_file,
    shared_key_file,
    trusted_directory,
    wrap_dek,
    wrap_from,
)

pytestmark = pytest.mark.native

ALGORITHMS = [AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305]
AAD = b"orders/v1"
VECTORS = Path(__file__).resolve().parents[2] / "hkdfguard-cryptoprovider-managed" / "tests" / "vectors" / "aead-sessions-v1-vectors.json"


class KeyFiles:
    """The key files the suite opens, from hkdfguard_test_support's process-wide pool (shared_key_file)."""

    def __init__(self, service: str) -> None:
        self.service = service

    def fresh(self, algorithm: AeadAlgorithm) -> str:
        """A key file holding a fresh DEK, for use under ``algorithm`` only."""
        return shared_fresh_key_file(self.service, algorithm)

    def vectors(self, algorithm: AeadAlgorithm, dek: bytes) -> str:
        """A key file holding the vectors' DEK, delivered with hkdfguard wrap, for ``algorithm`` only."""
        return shared_key_file(f"vectors-{self.service}-{algorithm.name}", lambda directory: wrap_dek(directory, self.service, dek))


@pytest.fixture(scope="module")
def service() -> str:
    return native_test_service()


@pytest.fixture(scope="module")
def directory(service: str) -> Iterator[Path]:
    with key_file_directory() as directory:
        yield directory


@pytest.fixture(scope="module")
def key_files(service: str) -> KeyFiles:
    return KeyFiles(service)


@pytest.fixture
def wrapped_service(service: str) -> str:
    require_wrapped_keys()
    return service


def open_key_file(path: str, algorithm: AeadAlgorithm, service: str) -> NativeCryptoProvider:
    provider = NativeCryptoProviderFactory().open_key_file(service, path, algorithm)
    assert isinstance(provider, NativeCryptoProvider)
    return provider


def encrypt(provider: CryptoProvider, plaintext: bytes, aad: bytes) -> bytes:
    value = bytearray(provider.get_value_buffer_length(len(plaintext)))
    return bytes(value[:provider.encrypt(bytearray(plaintext), aad, value)])


def decrypt(provider: CryptoProvider, value: bytes, aad: bytes) -> bytes:
    result = bytearray(provider.get_max_plaintext_length(len(value)))
    return bytes(result[:provider.decrypt(value, aad, result)])


def reveal(protector: DataProtector, formatted: str) -> str:
    result = bytearray(protector.get_max_decrypted_length(formatted))
    return result[:protector.decrypt(formatted, result)].decode()


# --- Key files ----------------------------------------------------------------------------------


def test_the_vectors_decrypt_through_a_key_file_holding_their_dek_delivered_with_hkdfguard_wrap(key_files: KeyFiles, service: str) -> None:
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    dek = bytes.fromhex(vectors["dek"])
    providers = {a: open_key_file(key_files.vectors(a, dek), a, service) for a in ALGORITHMS}  # one DEK, one algorithm: a file each
    try:
        assert sorted({v["algorithm"] for v in vectors["valid"]}) == [int(a) for a in ALGORITHMS]
        for vector in vectors["valid"]:
            provider = providers[AeadAlgorithm(vector["algorithm"])]
            assert decrypt(provider, vector["value"].encode("ascii"), bytes.fromhex(vector["aad"])) == bytes.fromhex(vector["plaintext"])

        for vector in vectors["invalid"]:
            if vector["algorithm"] not in (1, 2):
                continue  # an algorithm the API can't name
            provider = providers[AeadAlgorithm(vector["algorithm"])]
            aad = bytes.fromhex(vector.get("aad", ""))
            with pytest.raises(Exception) as caught:
                decrypt(provider, vector["value"].encode("ascii"), aad)
            if vector["expect"] == "CIPHERTEXT_AUTH_FAILED":
                assert isinstance(caught.value, AuthenticationTagMismatchError), f"{vector['id']}: {caught.value!r}"
            else:  # malformed: refused before or by the library
                assert isinstance(caught.value, (ValueError, CryptographicError)), f"{vector['id']}: {caught.value!r}"
    finally:
        for provider in providers.values():
            provider.close()


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_values_round_trip_under_each_algorithm_at_every_size(key_files: KeyFiles, service: str, algorithm: AeadAlgorithm) -> None:
    with open_key_file(key_files.fresh(algorithm), algorithm, service) as provider:
        for size in (0, 1, 2, 3, 32, 1024, 65536):
            plaintext = os.urandom(size)
            value = encrypt(provider, plaintext, AAD)

            assert len(value) == AeadValue.get_length(size)
            assert AeadValue.is_canonical(value)
            assert decrypt(provider, value, AAD) == plaintext


def test_a_wrong_aad_a_flipped_bit_or_a_truncation_is_refused(key_files: KeyFiles, service: str) -> None:
    algorithm = AeadAlgorithm.CHACHA20_POLY1305
    with open_key_file(key_files.fresh(algorithm), algorithm, service) as provider:
        value = encrypt(provider, b"a secret worth keeping", AAD)

        with pytest.raises(AuthenticationTagMismatchError):
            decrypt(provider, value, b"orders/v2")
        with pytest.raises(AuthenticationTagMismatchError):
            decrypt(provider, value, b"")
        flipped = bytearray(value)
        flipped[20] = ord("B") if flipped[20] == ord("A") else ord("A")
        with pytest.raises(AuthenticationTagMismatchError):
            decrypt(provider, bytes(flipped), AAD)
        with pytest.raises(AuthenticationTagMismatchError):
            decrypt(provider, value[:-4], AAD)  # a whole base64 quantum
        with pytest.raises(ValueError, match="Value malformed"):
            decrypt(provider, value[:-1], AAD)  # not a value at all


def test_a_value_is_not_read_by_another_key_file_nor_under_the_other_algorithm(key_files: KeyFiles, service: str) -> None:
    path = key_files.fresh(AeadAlgorithm.AES_256_GCM)
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    with open_key_file(path, AeadAlgorithm.AES_256_GCM, service) as aes, \
            open_key_file(key_files.vectors(AeadAlgorithm.AES_256_GCM, bytes.fromhex(vectors["dek"])), AeadAlgorithm.AES_256_GCM, service) as other:
        value = encrypt(aes, b"x", AAD)

        with pytest.raises(AuthenticationTagMismatchError):
            decrypt(other, value, AAD)
        with pytest.raises(RuntimeError, match="one algorithm for its whole life"):
            open_key_file(path, AeadAlgorithm.CHACHA20_POLY1305, service)


def test_a_missing_key_file_fails_the_open(directory: Path, service: str) -> None:
    path = str(directory / "missing.key")

    with pytest.raises(FileNotFoundError) as caught:
        open_key_file(path, AeadAlgorithm.AES_256_GCM, service)

    assert caught.value.filename == path
    assert service in str(caught.value)


def test_a_key_file_others_could_rewrite_is_untrusted(directory: Path, service: str) -> None:
    path = new_key_file(directory, service)
    if sys.platform == "win32":
        # Everyone may rewrite it: untrusted under either security model.
        icacls = os.path.join(os.environ["SYSTEMROOT"], "System32", "icacls.exe")
        subprocess.run([icacls, path, "/grant", "*S-1-1-0:(W)"], capture_output=True, check=True)
        assert current_user_sid()  # the file stays the test account's
    else:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IWGRP)

    with pytest.raises(PermissionError):
        open_key_file(path, AeadAlgorithm.AES_256_GCM, service)


def test_a_key_file_under_another_service_is_refused(directory: Path, service: str) -> None:
    path = new_key_file(directory, service)
    other = other_service()

    with pytest.raises(CryptographicError) as caught:
        open_key_file(path, AeadAlgorithm.AES_256_GCM, other)

    assert not isinstance(caught.value, AuthenticationTagMismatchError)
    assert other in str(caught.value)


def test_a_key_file_from_before_0_9_4_asks_to_be_wrapped_again(directory: Path, service: str) -> None:
    path = new_pre_094_key_file(directory, service)

    with pytest.raises(InvalidKeyFileError, match="must be wrapped again"):
        open_key_file(path, AeadAlgorithm.AES_256_GCM, service)


def test_a_key_file_outside_the_key_file_roots_says_where_key_files_may_live(service: str, tmp_path: Path) -> None:
    with outside_key_roots_directory(tmp_path) as outside:
        # A genuine key file, trusted in every other way: only its location is wrong.
        path = new_key_file(outside, service)

        with pytest.raises(PermissionError) as caught:
            open_key_file(path, AeadAlgorithm.AES_256_GCM, service)

    message = str(caught.value)
    assert OUTSIDE_ROOTS_ADVICE in message
    assert ("KeyFileRoots" if sys.platform == "darwin" else "KeyRootPaths" if sys.platform == "win32" else "[key_files] roots") in message
    assert str(int(NativeStatus.FILE_OUTSIDE_ROOTS)) in message


def native_builder(service: str) -> KeyRingBuilder:
    return KeyRingBuilder().with_service_name(service).with_crypto_provider_factory(NativeCryptoProviderFactory())


def test_a_ring_over_key_files_protects_and_reads_back_under_each_algorithm(key_files: KeyFiles, service: str) -> None:
    aes = key_files.fresh(AeadAlgorithm.AES_256_GCM)
    chacha = key_files.fresh(AeadAlgorithm.CHACHA20_POLY1305)
    with native_builder(service).with_key_file(1, aes, AeadAlgorithm.AES_256_GCM).build() as ring:
        first = ring.create_protector("orders").encrypt("written under version 1")

    with native_builder(service).with_key_file(1, aes, AeadAlgorithm.AES_256_GCM) \
            .with_key_file(2, chacha, AeadAlgorithm.CHACHA20_POLY1305).build() as rotated:
        protector = rotated.create_protector("orders")
        second = protector.encrypt("written under version 2")

        assert second.startswith("enc::v2::")
        assert reveal(protector, first) == "written under version 1"
        assert reveal(protector, second) == "written under version 2"
        with pytest.raises(CryptographicError):
            reveal(rotated.create_protector("invoices"), second)


# --- A release, end to end ------------------------------------------------------------------------


@pytest.fixture(scope="module")
def release(service: str) -> tuple[str, dict[str, str]]:
    """What a release pipeline does: protect configuration under a fresh DEK and deliver that DEK
    into the release's key file with hkdfguard wrap."""
    secrets = {"ConnectionStrings:Admin": "Server=db;Password=s3cret", "Api:Key": "k-0123"}
    with PipelineDataProtector(DefaultFormatProvider(), 3) as pipeline:
        configuration = {key: pipeline.encrypt(secret, key) for key, secret in secrets.items()}
        dek = bytearray(base64.b64decode(bytes(pipeline.get_key_as_base64())))
    return shared_key_file(f"release-{service}", lambda shared: wrap_dek(shared, service, bytes(dek))), configuration


def read(ring: KeyRing, configuration: dict[str, str], key: str) -> str:
    return reveal(ring.create_protector(ProtectedConfigurationPurpose.for_key(key)), configuration[key])


def test_a_deployment_decrypts_through_its_key_file_and_a_restart_reveals_the_same_key(release: tuple[str, dict[str, str]], service: str) -> None:
    key_file, configuration = release

    with native_builder(service).with_key_file(3, key_file).build() as ring:
        assert read(ring, configuration, "ConnectionStrings:Admin") == "Server=db;Password=s3cret"
        assert read(ring, configuration, "Api:Key") == "k-0123"

    edited = dict(configuration, **{"Api:Key": configuration["ConnectionStrings:Admin"]})  # an edited configuration file
    with native_builder(service).with_key_file(3, key_file).build() as restarted:
        assert read(restarted, configuration, "Api:Key") == "k-0123"
        with pytest.raises(AuthenticationTagMismatchError):
            read(restarted, edited, "Api:Key")


def test_a_release_key_file_under_another_service_or_tampered_refuses_to_build(release: tuple[str, dict[str, str]], directory: Path,
                                                                               service: str) -> None:
    key_file, _ = release
    with pytest.raises(CryptographicError):
        native_builder(other_service()).with_key_file(3, key_file).build()

    # The last byte is part of the payload's tag or KEK fingerprint, which the library checks on open.
    tampered = directory / "tampered.key"
    data = bytearray(Path(key_file).read_bytes())
    data[-1] ^= 0x01
    tampered.write_bytes(data)
    tampered.chmod(0o600)
    with pytest.raises(CryptographicError):
        native_builder(service).with_key_file(3, tampered).build()


# --- Pipeline to host, end to end -----------------------------------------------------------------

PIPELINE_KEY_VERSION = 7
PIPELINE_SECRETS = {
    "db-password": "correct horse battery staple",
    "api-key": "sk_live_" + "x" * 40,
    "greeting": "héllo, wörld - 你好",
    "big": "z" * 20_000,
}


class InMemoryStoreWriter(SecretPipelineWriter):
    """A store holding PIPELINE_SECRETS, read by name."""

    def __init__(self, protector: PipelineDataProtector) -> None:
        super().__init__(protector, list(PIPELINE_SECRETS), lambda name: all(c.isascii() and (c.isalnum() or c == "-") for c in name))

    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        secret = PIPELINE_SECRETS.get(name)
        if secret is not None:
            self._protect_secret(bytearray(secret.encode()), requests, values)


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_a_pipelines_values_are_read_back_on_the_host_through_the_key_file_its_dek_was_wrapped_into(service: str, algorithm: AeadAlgorithm) -> None:
    """A PipelineDataProtector of each algorithm writes a store's secrets as FilePerSecretCache's files
    and pipes its DEK, through write_dek, to hkdfguard wrap --dek-stdin; a ring over the resulting key
    file, registered with the protector's version and algorithm, reads every value back through the
    cache. One key file per algorithm, from the shared pool (one native session each)."""
    format_provider = DefaultFormatProvider(64 * 1024)
    with trusted_directory() as secrets_folder:
        # The pipeline: no native library, no key ring - only the protector's own DEK.
        with PipelineDataProtector(format_provider, PIPELINE_KEY_VERSION, algorithm) as protector:
            with InMemoryStoreWriter(protector) as writer:
                writer.pull_secrets()
                writer.write_protected_secret_files(secrets_folder)
            key_file = shared_key_file(f"pipeline-{service}-{algorithm.name}",
                                       lambda directory: wrap_from(directory, service, protector.write_dek))
            version, registered = protector.key_version, protector.algorithm  # the host's key_files entry, with key_file

        # The host: the key file at the pipeline's version, with the pipeline's algorithm.
        with native_builder(service).with_format_provider(format_provider).with_key_file(version, key_file, registered).build() as ring:
            cache = FilePerSecretCache(secrets_folder, current_user_trust(), ring, format_provider)
            for name, expected in PIPELINE_SECRETS.items():
                result = bytearray(cache.find_max_decrypted_length(name) or 0)
                assert result[: cache.decrypt(name, result)].decode() == expected, name


# --- Native ephemeral keys (§8.5) ---------------------------------------------------------------


def native_storage(service: str) -> KeyRingBuilder:
    return native_builder(service).with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE)


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda a: a.name)
def test_a_ring_with_native_storage_round_trips_under_each_algorithm(wrapped_service: str, algorithm: AeadAlgorithm) -> None:
    with native_storage(wrapped_service).with_algorithm(algorithm).with_ephemeral_key(1).with_ephemeral_key(2).build() as ring:
        protector = ring.create_protector("sessions")

        formatted = protector.encrypt("kept by the native library")

        assert formatted.startswith("enc::v2::")
        assert reveal(protector, formatted) == "kept by the native library"
        assert all(ring.get(v).algorithm is algorithm for v in (1, 2))


def test_two_native_keys_do_not_read_each_others_values(wrapped_service: str) -> None:
    with native_storage(wrapped_service).with_ephemeral_key(1).build() as one, native_storage(wrapped_service).with_ephemeral_key(1).build() as two:
        formatted = one.create_protector("sessions").encrypt("only for one")

        with pytest.raises(CryptographicError):
            reveal(two.create_protector("sessions"), formatted)


def test_a_service_with_no_kek_fails_the_build(wrapped_service: str) -> None:
    with pytest.raises(CryptographicError, match=UNPROVISIONED_SERVICE.replace(".", r"\.")):
        native_storage(UNPROVISIONED_SERVICE).with_ephemeral_key(1).build()


def test_native_ephemeral_keys_protect_values_and_the_cache(wrapped_service: str) -> None:
    from hkdfguard.cache import ProtectedCache

    with native_storage(wrapped_service).with_ephemeral_key(100).build() as ring:
        protector = ring.create_protector("session")
        formatted = protector.encrypt("runtime value")
        assert formatted.startswith("enc::v100::")
        assert reveal(protector, formatted) == "runtime value"

        cache = ProtectedCache(ring)
        cache.add("token", "cached secret")
        result = bytearray(cache.find_max_decrypted_length("token") or 0)
        assert result[:cache.decrypt("token", result)].decode() == "cached secret"


def test_a_release_key_file_and_native_ephemeral_keys_together(release: tuple[str, dict[str, str]], wrapped_service: str) -> None:
    key_file, configuration = release

    with native_storage(wrapped_service).with_key_file(3, key_file).with_ephemeral_key(100).build() as ring:
        assert read(ring, configuration, "Api:Key") == "k-0123"
        assert ring.get_current().version == 100
        assert ring.create_protector("new").encrypt("value").startswith("enc::v100::")


# --- Tests that need a policy setting (§14.4) ----------------------------------------------------
#
# Each runs only when its variable states the setting is in force in the installed policy, which only
# root can change. Run them alone, with the policy changed, then restore it:
#
#   HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS=1      [session]  max_wrapped_sessions = 1
#   HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS=60  [payloads] encrypt_max_age_seconds = 60
#
# (Linux's policy.toml; on macOS and Windows, SessionMaxWrappedSessions and PayloadEncryptMaxAgeSeconds.)
# For example: uv run pytest packages/hkdfguard-native -k policy. The session tests assume no other
# test in the process holds a wrapped-key session, and the age test would break any test that
# encrypts under a key more than a minute old.

MAX_WRAPPED_SESSIONS_VARIABLE = "HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS"
ENCRYPT_MAX_AGE_VARIABLE = "HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS"


def require_policy(variable: str, value: str) -> None:
    if os.environ.get(variable) != value:
        pytest.skip(f"Set {variable}={value} while the installed native policy sets it.")


def test_policy_one_wrapped_session_refuses_a_second_key_until_the_first_is_released(wrapped_service: str) -> None:
    require_policy(MAX_WRAPPED_SESSIONS_VARIABLE, "1")
    factory = NativeCryptoProviderFactory()
    first = factory.create_native_ephemeral(wrapped_service, AeadAlgorithm.AES_256_GCM)

    with pytest.raises(CryptographicError, match=policy_setting("max_wrapped_sessions", "SessionMaxWrappedSessions")):
        factory.create_native_ephemeral(wrapped_service, AeadAlgorithm.AES_256_GCM)

    first.close()  # releases its session
    with factory.create_native_ephemeral(wrapped_service, AeadAlgorithm.AES_256_GCM) as second:
        assert second.algorithm is AeadAlgorithm.AES_256_GCM


def test_policy_a_ring_holds_its_session_until_it_is_closed(wrapped_service: str) -> None:
    require_policy(MAX_WRAPPED_SESSIONS_VARIABLE, "1")
    ring = native_storage(wrapped_service).with_ephemeral_key(1).build()
    formatted = ring.create_protector("sessions").encrypt("x")

    with pytest.raises(CryptographicError):
        native_storage(wrapped_service).with_ephemeral_key(1).build()

    ring.close()
    with native_storage(wrapped_service).with_ephemeral_key(1).build() as following:
        assert following.create_protector("sessions").encrypt("y").startswith("enc::v1::")
    assert formatted.startswith("enc::v1::")


def test_policy_past_encrypt_max_age_a_key_file_and_a_native_key_stop_encrypting_and_still_decrypt(wrapped_service: str, directory: Path) -> None:
    require_policy(ENCRYPT_MAX_AGE_VARIABLE, "60")
    factory = NativeCryptoProviderFactory()
    with factory.open_key_file(wrapped_service, new_key_file(directory, wrapped_service), AeadAlgorithm.AES_256_GCM) as key_file, \
            factory.create_native_ephemeral(wrapped_service, AeadAlgorithm.CHACHA20_POLY1305) as native:
        values = [(p, encrypt(p, b"hello", b"aged")) for p in (key_file, native)]

        # dek_created_at is in whole seconds, and the limit is "older than": a little over a minute.
        time.sleep(63)

        for provider, value in values:
            with pytest.raises(EncryptionLimitReachedError, match=policy_setting("encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds")):
                encrypt(provider, b"hello", b"aged")
            assert decrypt(provider, value, b"aged") == b"hello"
