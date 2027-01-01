"""End to end over the real hkdfguard-pipeline: a pipeline whose DEK never enters Python encrypts a
secret store's values and seals the DEK, and a host wraps it from the envelope and decrypts them.

scripts/check-pipeline-agent.sh builds the two tools and runs these. The host is ``hkdfguard`` built with
``--cfg hkdfguard_test_paths``, so that it reads the policy a test writes and needs no root, TPM or
installed policy."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, MutableMapping, Sequence
from datetime import timedelta
from pathlib import Path

import pytest
from hkdfguard.abstractions import AeadAlgorithm, PipelineValueEncryptor
from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent, PipelineToolError
from hkdfguard.pipeline import SecretPipelineWriter, SecretRequest

SERVICE = "com.example.orders"
KEY_VERSION = 3
TOOL = os.environ.get("HKDFGUARD_TEST_PIPELINE_TOOL", "")
HOST_TOOL = os.environ.get("HKDFGUARD_TEST_PIPELINE_HOST_TOOL", "")

pytestmark = pytest.mark.skipif(sys.platform != "linux" or not TOOL or not HOST_TOOL,
                                reason="on Linux, set HKDFGUARD_TEST_PIPELINE_TOOL and HKDFGUARD_TEST_PIPELINE_HOST_TOOL to hkdfguard-pipeline "
                                       "and a test build of hkdfguard, or run scripts/check-pipeline-agent.sh")


class MemoryWriter(SecretPipelineWriter):
    """Over a secret store held in memory."""

    def __init__(self, protector: PipelineValueEncryptor, store: dict[str, str]) -> None:
        super().__init__(protector, list(store), lambda _: True)
        self._store = store

    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        self._protect_secret(bytearray(self._store[name].encode()), requests, values)


class Host:
    """A host and its pipeline, on this machine."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        for name in ("secrets", "delivery", "delivery/state", "keys", "run"):
            (folder / name).mkdir(mode=0o700)
        self.write("secrets/" + SERVICE, secrets.token_bytes(32))
        self.run("signer-key", "create", "--private-key-out", str(folder / "signer.key"), "--public-key-out", str(folder / "signer.pub"))
        self.fingerprint = self.run("delivery-signer", "fingerprint", "--public-key", str(folder / "signer.pub")).strip()
        self.write("policy.toml", f"""security_model = "developer"
[selection]
mode = "require"
provider = "external-secret"
[external_secret]
dir = "{folder}/secrets"
[startup_behavior]
setup_min_delay_ms = 0
[key_files]
roots = ["{folder}"]
[delivery]
key_dir = "{folder}/delivery"
[delivery.pinned_signers]
"{SERVICE}" = ["{self.fingerprint}"]
""".encode())
        key = self.run("delivery-key", "create", "--service-name", SERVICE, "--public-key-out", str(folder / "host-01.ek")).strip()
        self.write("hosts.toml", f'[[hosts]]\nname = "host-01"\nencapsulation_key = "host-01.ek"\nfingerprint = "{key}"\n'.encode())

    def write(self, name: str, contents: bytes) -> None:
        with open(os.open(self.folder / name, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as file:
            file.write(contents)

    def run(self, *arguments: str) -> str:
        done = subprocess.run([HOST_TOOL, *arguments], capture_output=True, timeout=60, check=False,
                              env=os.environ | {"HKDFGUARD_POLICY_FILE": str(self.folder / "policy.toml")})
        if done.returncode != 0:
            raise RuntimeError(f"hkdfguard {arguments[0]}: exit code {done.returncode}: {done.stderr.decode()}")
        return done.stdout.decode()

    def agent(self, algorithm: AeadAlgorithm = AeadAlgorithm.AES_256_GCM) -> PipelineAgent:
        return PipelineAgent(SERVICE, self.folder / "hosts.toml", KEY_VERSION, algorithm, tool_path=TOOL, agent_folder=self.folder / "run",
                             lifetime=timedelta(minutes=2))

    def wrap(self, envelope: Path) -> str:
        key_file = str(self.folder / "keys" / "orders.key")
        self.run("wrap", "-sn", SERVICE, "-kf", key_file, "--dek-envelope-file", str(envelope))
        return key_file

    def require_no_agent(self) -> None:
        for _ in range(100):  # the agent answers just before it removes its folder
            if not os.listdir(self.folder / "run"):
                return
            time.sleep(0.02)
        pytest.fail("the agent's folder was left behind")


@pytest.fixture
def host() -> Iterator[Host]:
    # Not tmp_path: neither the agent nor the host uses a folder beneath /tmp.
    root = os.environ.get("HKDFGUARD_TEST_TMPDIR") or str(Path.home() / ".cache")
    folder = Path(tempfile.mkdtemp(prefix="hkg-", dir=root))
    try:
        yield Host(folder)
    finally:
        shutil.rmtree(folder)


@pytest.mark.parametrize("algorithm", AeadAlgorithm)
def test_secrets_are_read_on_the_host_the_dek_was_sealed_to(host: Host, algorithm: AeadAlgorithm) -> None:
    store = {"prod/api-key": "k-0123456789", "prod/greeting": "pässwörd with a newline\n"}
    with host.agent(algorithm) as agent:
        with MemoryWriter(agent, store) as writer:
            writer.pull_secrets()
            writer.write_protected_secret_files(host.folder / "out")
        release = agent.export_sealed(host.folder / "release", expires_in=timedelta(minutes=10), signing_key_file=host.folder / "signer.key")
        host.require_no_agent()

    assert release.signed and release.signer_fingerprint == host.fingerprint
    [sealed] = release.hosts
    assert (sealed.name, sealed.expires_at - sealed.created_at) == ("host-01", timedelta(minutes=10))
    key_file = host.wrap(sealed.envelope_file)
    for secret, want in store.items():
        file_name = SecretPipelineWriter.get_file_name(secret)
        prefix, value = (host.folder / "out" / file_name).read_text().rsplit("::", 1)
        assert prefix == f"enc::v{KEY_VERSION}"

        def decrypt(name: str, value: str = value) -> str:
            return host.run("decrypt", "-sn", SERVICE, "-kf", key_file, "--secret-name", name, "--algorithm",
                            "aesgcm256" if algorithm == AeadAlgorithm.AES_256_GCM else "chachapoly", "--value", value, "--raw")

        assert decrypt(file_name) == want
        with pytest.raises(RuntimeError):
            decrypt("another")


def test_with_an_outside_signer_the_envelopes_are_unsigned(host: Host) -> None:
    with host.agent() as agent:
        release = agent.export_sealed(host.folder / "release", expires_in=timedelta(minutes=1), signer_public_key_file=host.folder / "signer.pub")
    [sealed] = release.hosts
    assert not release.signed and release.signer_fingerprint == host.fingerprint
    assert sealed.mu_file is not None and len(sealed.mu_file.read_bytes()) == 64
    with pytest.raises(RuntimeError):
        host.wrap(sealed.envelope_file)


def test_closed_it_exports_nothing(host: Host) -> None:
    with host.agent() as agent:
        agent.encrypt("", "empty")
        # A signing key that isn't there leaves the agent running, to be asked again.
        with pytest.raises(PipelineToolError):
            agent.export_sealed(host.folder / "release", expires_in=timedelta(minutes=1), signing_key_file=host.folder / "absent")
        agent.encrypt("x", "café-🔑")
    host.require_no_agent()
    assert not (host.folder / "release").exists()
