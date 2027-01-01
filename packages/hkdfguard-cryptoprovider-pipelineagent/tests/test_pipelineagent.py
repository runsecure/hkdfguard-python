"""PipelineAgent against a fake tool: a shell script that records how it was called and answers from
files beside it. test_pipelineagent_integration.py runs the real one."""

from __future__ import annotations

import base64
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from hkdfguard.abstractions import (
    AeadAlgorithm,
    EncryptedFormatError,
    ObjectClosedError,
    PipelineDataProtector,
    PipelineValueEncryptor,
    PlatformNotSupportedError,
)
from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent, PipelineAgentError, PipelineToolError, Release, SealedHost, _agent
from hkdfguard.dataencryptionkey import DefaultFormatProvider

linux = pytest.mark.skipif(sys.platform != "linux", reason="hkdfguard-pipeline runs on Linux only")

FAKE = r"""#!/bin/sh
here=$(dirname "$0")
command=$1
{ for a in "$@"; do printf '%s\n' "$a"; done; } > "$here/$command.args"
env > "$here/$command.env"
echo "$command" >> "$here/calls"
[ "$command" = encrypt ] && [ ! -f "$here/unread" ] && cat > "$here/encrypt.stdin"
[ -f "$here/$command.sh" ] && . "$here/$command.sh"
[ -f "$here/$command.out" ] && cat "$here/$command.out"
exit 0
"""

MANIFEST = """{"format":"hkdfguard-pipeline-manifest-v1","mode":"sealed","signer_fingerprint":"ab","signed":SIGNED,"values":[],
"hosts":[{"name":"HOST","delivery_key_id":"cd","envelope_id":"ef","created_at":100,"expires_at":1000}],"added_later":1}"""


def manifest(*, signed: bool = True, host: str = "orders-01") -> str:
    return MANIFEST.replace("SIGNED", str(signed).lower()).replace("HOST", host)


class FakeTool:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.path = folder / "tool"
        self.socket = folder / "agent.sock"
        self.path.write_text(FAKE)
        self.path.chmod(0o700)
        self.write("start.out", f"HKDFGUARD_PIPELINE_AGENT={self.socket}\n")

    def write(self, name: str, contents: str) -> None:
        (self.folder / name).write_text(contents)

    def lines(self, name: str) -> list[str]:
        path = self.folder / name
        return path.read_text().splitlines() if path.exists() else []

    def answer(self, version: int, length: int) -> str:
        """Has encrypt print a value of the form a plaintext of ``length`` bytes has."""
        value = f"enc::v{version}::{base64.b64encode(bytes(12 + length + 16)).decode()}"
        self.write("encrypt.out", value + "\n")
        return value

    def exports(self, text: str) -> None:
        """Has export write a release for one host, orders-01, with a manifest of its own."""
        self.write("manifest", text)
        self.write("export.sh", 'out=$5; mkdir -p "$out/hosts/orders-01"; cp "$here/manifest" "$out/manifest.json"\n'
                                'for n in envelope message mu; do echo x > "$out/hosts/orders-01/dek.$n"; done')

    def start(self, **options: Any) -> PipelineAgent:
        arguments: dict[str, Any] = {"service_name": "com.company.orders", "hosts_file": "/deploy/hosts.toml", "key_version": 3,
                                     "algorithm": AeadAlgorithm.AES_256_GCM, "tool_path": self.path, "agent_folder": "/run/agents"}
        return PipelineAgent(**(arguments | options))


@pytest.fixture
def tool(tmp_path: Path) -> FakeTool:
    return FakeTool(tmp_path)


@pytest.mark.skipif(sys.platform == "linux", reason="for every platform but Linux")
def test_elsewhere_it_says_what_to_use(tool: FakeTool) -> None:
    with pytest.raises(PlatformNotSupportedError, match="managed"):
        tool.start()


def test_a_pipeline_data_protector_is_a_value_encryptor_too() -> None:
    assert issubclass(PipelineDataProtector, PipelineValueEncryptor)
    assert issubclass(PipelineAgent, PipelineValueEncryptor)


@linux
class TestStart:
    def test_runs_a_sealed_agent_with_no_credential_in_its_environment(self, tool: FakeTool, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-pass-on")
        agent = tool.start(lifetime=timedelta(minutes=5))

        assert tool.lines("start.args") == ["start", "--service-name", "com.company.orders", "--export", "sealed", "--hosts", "/deploy/hosts.toml",
                                            "--ttl", "300", "--agent-dir", "/run/agents"]
        # PWD, SHLVL and _ are the fake's shell's own.
        assert {line.partition("=")[0] for line in tool.lines("start.env")} <= {"PATH", "HOME", "LANG", "TZ", "PWD", "SHLVL", "_", "OLDPWD"}
        assert (agent.key_version, agent.algorithm) == (3, AeadAlgorithm.AES_256_GCM)
        assert repr(agent) == "PipelineAgent(key_version=3, algorithm=AES_256_GCM)"

    @pytest.mark.parametrize(("options", "error"), [
        ({"service_name": ""}, ValueError), ({"service_name": None}, TypeError), ({"hosts_file": ""}, ValueError),
        ({"algorithm": 1}, ValueError), ({"key_version": -1}, ValueError), ({"key_version": 2**31}, ValueError), ({"key_version": "3"}, TypeError),
        ({"tool_path": "hkdfguard-pipeline"}, ValueError), ({"agent_folder": None}, ValueError), ({"agent_folder": ""}, ValueError),
        ({"lifetime": timedelta(seconds=1)}, ValueError), ({"lifetime": timedelta(hours=25)}, ValueError),
        ({"lifetime": timedelta(minutes=1, milliseconds=1)}, ValueError), ({"lifetime": 60}, TypeError),
    ])
    def test_refuses_options_before_running_the_tool(self, tool: FakeTool, monkeypatch: pytest.MonkeyPatch, options: dict[str, Any],
                                                     error: type[Exception]) -> None:
        monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
        with pytest.raises(error):
            tool.start(**options)
        assert tool.lines("calls") == []

    def test_uses_the_users_runtime_folder(self, tool: FakeTool, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/7")
        tool.start(agent_folder=None)
        assert tool.lines("start.args")[-1] == "/run/user/7"

    def test_reports_the_tools_refusal(self, tool: FakeTool) -> None:
        tool.write("start.sh", r"printf 'error: RLIMIT_MEMLOCK is \033[31mtoo low\nraise it\n' >&2; exit 1")
        with pytest.raises(PipelineToolError) as refusal:
            tool.start()
        assert (refusal.value.command, refusal.value.exit_code) == ("start", 1)
        assert refusal.value.message == r"RLIMIT_MEMLOCK is \x1b[31mtoo low raise it"

    def test_reports_a_missing_tool(self, tool: FakeTool) -> None:
        with pytest.raises(FileNotFoundError):
            tool.start(tool_path=tool.folder / "absent")

    @pytest.mark.parametrize("answer", ["", "HKDFGUARD_PIPELINE_AGENT=\n", "HKDFGUARD_PIPELINE_AGENT=relative\n", "OTHER=/a\n", "/a\n",
                                        "HKDFGUARD_PIPELINE_AGENT=/a\n/b\n"])
    def test_refuses_an_answer_that_is_not_a_socket(self, tool: FakeTool, answer: str) -> None:
        tool.write("start.out", answer)
        with pytest.raises(PipelineAgentError):
            tool.start()

    def test_a_ctrl_c_while_the_agent_starts_ends_it(self, tool: FakeTool) -> None:
        # Sent to a whole process group, as a terminal does: the tool must outlive it to say where its agent is.
        tool.write("start.sh", 'touch "$here/starting"; sleep 0.5')
        code = ("import signal, sys; from hkdfguard.abstractions import AeadAlgorithm; from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent\n"
                "signal.signal(signal.SIGINT, signal.default_int_handler)  # a background job starts with it ignored\n"
                "try: PipelineAgent('com.company.orders', '/h', 3, AeadAlgorithm.AES_256_GCM, tool_path=sys.argv[1], agent_folder='/run/agents')\n"
                "except KeyboardInterrupt: sys.exit(42)")
        with subprocess.Popen([sys.executable, "-c", code, str(tool.path)], start_new_session=True) as pipeline:
            try:
                deadline = time.monotonic() + 30
                while not (tool.folder / "starting").exists():
                    assert time.monotonic() < deadline and pipeline.poll() is None
                    time.sleep(0.005)
                os.killpg(pipeline.pid, signal.SIGINT)
                assert pipeline.wait(30) == 42
            finally:
                pipeline.kill()
        assert tool.lines("calls") == ["start", "stop"]


@linux
class TestEncrypt:
    @pytest.mark.parametrize("make", [str, str.encode, lambda t: bytearray(t.encode()), lambda t: memoryview(t.encode())])
    def test_sends_the_value_on_standard_input_only(self, tool: FakeTool, make: Callable[[str], Any]) -> None:
        agent = tool.start()
        text = "pässwörd\n"
        plaintext = make(text)
        want = tool.answer(3, len(text.encode()))

        assert agent.encrypt(plaintext, "prod__orders__key") == want

        assert (tool.folder / "encrypt.stdin").read_text() == text
        assert tool.lines("encrypt.args") == ["encrypt", "--agent", str(tool.socket), "--secret-name", "prod__orders__key", "--purpose", "configuration",
                                              "--algorithm", "aesgcm256", "--key-version", "3", "--value-stdin"]
        assert plaintext == make(text)

    def test_the_callers_buffer_is_free_afterwards(self, tool: FakeTool) -> None:
        agent = tool.start()
        tool.answer(3, 1)
        plaintext = bytearray(b"x")
        agent.encrypt(plaintext, "name")
        plaintext += b"y"  # a BufferError while a view of it is left

    def test_an_empty_value(self, tool: FakeTool) -> None:
        agent = tool.start()
        want = tool.answer(3, 0)
        assert agent.encrypt("", "name") == agent.encrypt(b"", "name") == want

    def test_a_value_longer_than_a_pipe_holds(self, tool: FakeTool) -> None:
        agent = tool.start(format_provider=DefaultFormatProvider(2 << 20))
        plaintext = b"0123456789abcdef" * (PipelineAgent.MAX_PLAINTEXT_LENGTH // 16)
        want = tool.answer(3, len(plaintext))
        assert agent.encrypt(plaintext, "name") == want
        assert (tool.folder / "encrypt.stdin").read_bytes() == plaintext

    def test_names_chacha20_poly1305_as_the_tool_does(self, tool: FakeTool) -> None:
        agent = tool.start(algorithm=AeadAlgorithm.CHACHA20_POLY1305)
        tool.answer(3, 1)
        agent.encrypt("x", "name")
        assert "chachapoly" in tool.lines("encrypt.args")

    def test_a_name_is_utf8_whatever_the_locale(self, tool: FakeTool) -> None:
        tool.answer(3, 1)
        code = ("import sys; from hkdfguard.abstractions import AeadAlgorithm; from hkdfguard.cryptoprovider.pipelineagent import PipelineAgent\n"
                "assert sys.getfilesystemencoding() != 'utf-8'\n"
                "a = PipelineAgent('com.company.orders', '/h', 3, AeadAlgorithm.AES_256_GCM, tool_path=sys.argv[1], agent_folder='/run/agents')\n"
                "a.encrypt('x', 'caf\\u00e9-\\ud83d\\udd11')")
        subprocess.run([sys.executable, "-X", "utf8=0", "-c", code, str(tool.path)], check=True, timeout=30,
                       env=os.environ | {"LC_ALL": "C", "PYTHONCOERCECLOCALE": "0"})
        assert "café-🔑".encode() in (tool.folder / "encrypt.args").read_bytes().split(b"\n")

    def test_refuses_anything_but_the_value_encrypted(self, tool: FakeTool) -> None:
        agent = tool.start()
        value = tool.answer(3, 1)
        for answer in ("", value.rpartition("::")[2] + "\n", value + "\nmore\n", tool.answer(4, 1), tool.answer(3, 2)):
            tool.write("encrypt.out", answer)
            with pytest.raises((PipelineAgentError, EncryptedFormatError)):
                agent.encrypt("x", "name")

    def test_refuses_a_value_over_the_hosts_format_limit(self, tool: FakeTool) -> None:
        tool.answer(3, 4000)
        with pytest.raises(EncryptedFormatError):
            tool.start().encrypt("x" * 4000, "name")
        tool.start(format_provider=DefaultFormatProvider(8192)).encrypt("x" * 4000, "name")

    @pytest.mark.parametrize(("plaintext", "name", "error"), [
        ("x", "", ValueError), ("x", "\ud800", ValueError), ("x", "a\0b", ValueError), ("x", None, TypeError), (None, "name", TypeError),
        (1, "name", TypeError), (b"\xff", "name", ValueError), ("\ud800", "name", ValueError),
        (bytes(PipelineAgent.MAX_PLAINTEXT_LENGTH + 1), "name", ValueError),
    ])
    def test_refuses_bad_arguments_without_running_the_tool(self, tool: FakeTool, plaintext: Any, name: Any, error: type[Exception]) -> None:
        agent = tool.start()
        with pytest.raises(error):
            agent.encrypt(plaintext, name)
        assert tool.lines("calls") == ["start"]

    def test_no_error_quotes_the_name_or_the_value(self, tool: FakeTool, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_agent, "_CALL_TIMEOUT", 0.2)
        agent = tool.start()
        tool.write("encrypt.sh", "exec sleep 30")
        with pytest.raises(TimeoutError) as hung:
            agent.encrypt("s3cret", "private-name")
        tool.path.unlink()
        with pytest.raises(FileNotFoundError) as absent:
            agent.encrypt("s3cret", "private-name")
        for failure in (hung, absent):
            shown = "".join(str(e) for e in (failure.value, failure.value.__cause__))
            assert "private-name" not in shown and "s3cret" not in shown

    def test_a_tool_that_ends_without_reading_the_value(self, tool: FakeTool) -> None:
        agent = tool.start()
        tool.write("unread", "")
        tool.write("encrypt.sh", "echo 'error: the agent has ended' >&2; exit 1")
        with pytest.raises(PipelineToolError, match="the agent has ended"):
            agent.encrypt(b"x" * (1 << 20), "name")

    def test_output_past_the_limit_is_refused_and_not_kept(self, tool: FakeTool) -> None:
        agent = tool.start()
        tool.write("encrypt.sh", "head -c 5000000 /dev/zero")
        with pytest.raises(PipelineAgentError, match="printed over"):
            agent.encrypt("x", "name")


@linux
class TestClose:
    def test_stops_the_agent_once_and_ends_encrypting(self, tool: FakeTool) -> None:
        with tool.start() as agent:
            agent.close()
        assert tool.lines("calls") == ["start", "stop"]
        with pytest.raises(ObjectClosedError):
            agent.encrypt("x", "name")
        with pytest.raises(ObjectClosedError):
            agent.export_sealed("out", expires_in=timedelta(hours=1), signing_key_file="k")

    def test_waits_for_the_encryption_under_way(self, tool: FakeTool) -> None:
        agent = tool.start()
        want = tool.answer(3, 1)
        tool.write("encrypt.sh", 'touch "$here/encrypting"; sleep 0.3; echo encrypted >> "$here/calls"')
        results: list[str] = []
        threads = [threading.Thread(target=lambda: results.append(agent.encrypt("x", "name"))) for _ in range(3)]
        for thread in threads:
            thread.start()
        while tool.lines("calls").count("encrypt") < 3:
            time.sleep(0.005)
        agent.close()
        for thread in threads:
            thread.join()
        assert results == [want] * 3
        assert tool.lines("calls") == ["start", *["encrypt"] * 3, *["encrypted"] * 3, "stop"]  # side by side, then the stop

    def test_an_agent_that_is_gone(self) -> None:
        # Not tmp_path, which can be too long for a socket's path.
        with tempfile.TemporaryDirectory(prefix="hkg-") as folder:
            self._check_an_agent_that_is_gone(FakeTool(Path(folder)))

    def _check_an_agent_that_is_gone(self, tool: FakeTool) -> None:
        tool.write("stop.sh", "echo 'error: no' >&2; exit 1")
        agent = tool.start()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(tool.socket))
            listener.listen()
            with pytest.raises(PipelineToolError):
                agent.close()
        agent.close()  # killed, an agent leaves its socket behind with nothing listening
        tool.socket.unlink()
        tool.start().close()  # its lifetime over, it has removed its socket


@linux
class TestExportSealed:
    @pytest.mark.parametrize("signed", [True, False])
    def test_returns_each_hosts_files_and_ends_the_agent(self, tool: FakeTool, signed: bool) -> None:
        agent = tool.start()
        tool.exports(manifest(signed=signed))
        out = tool.folder / "out"
        host = out / "hosts" / "orders-01"
        if signed:
            release = agent.export_sealed(out, expires_in=timedelta(minutes=15), signing_key_file="/k/signer.key")
            flags = ["--sign-key", "/k/signer.key"]
        else:
            release = agent.export_sealed(out, expires_in=timedelta(minutes=15), signer_public_key_file="/k/signer.pub")
            flags = ["--unsigned", "--signer-public-key", "/k/signer.pub"]

        assert tool.lines("export.args") == ["export", "--agent", str(tool.socket), "--out", str(out), "--expires-in", "900", *flags]
        assert release == Release(out, out / "manifest.json", "ab", signed, (SealedHost(
            "orders-01", host / "dek.envelope", None if signed else host / "dek.message", None if signed else host / "dek.mu", "cd", "ef",
            datetime.fromtimestamp(100, UTC), datetime.fromtimestamp(1000, UTC)),))
        with pytest.raises(ObjectClosedError):
            agent.encrypt("x", "name")
        agent.close()
        assert "stop" not in tool.lines("calls")

    def test_refused_by_the_tool_can_be_made_again(self, tool: FakeTool) -> None:
        agent = tool.start()
        tool.write("export.sh", "echo 'error: no key' >&2; exit 1")
        with pytest.raises(PipelineToolError, match="no key"):
            agent.export_sealed(tool.folder / "out", expires_in=timedelta(hours=1), signing_key_file="/k")
        tool.exports(manifest())
        agent.export_sealed(tool.folder / "out", expires_in=timedelta(hours=1), signing_key_file="/k")

    @pytest.mark.parametrize(("folder", "options"), [
        ("out", {"expires_in": timedelta(0), "signing_key_file": "k"}), ("out", {"expires_in": timedelta(hours=1)}),
        ("out", {"expires_in": timedelta(hours=1), "signing_key_file": "k", "signer_public_key_file": "p"}),
        ("", {"expires_in": timedelta(hours=1), "signing_key_file": "k"}), ("out", {"expires_in": timedelta(hours=1), "signing_key_file": ""}),
    ])
    def test_refuses_options_without_running_the_tool(self, tool: FakeTool, folder: str, options: dict[str, Any]) -> None:
        with pytest.raises(ValueError):
            tool.start().export_sealed(folder, **options)
        assert tool.lines("calls") == ["start"]

    @pytest.mark.parametrize("text", [
        "{", "[]", "\xff", "[" * 200_000, manifest().replace("manifest-v1", "manifest-v2"), manifest().replace('"sealed"', '"plain"'), manifest(signed=False),
        manifest(host="../orders-01"), manifest(host="."), manifest(host=""), manifest(host="orders-02"),
        manifest().replace("1000", "1e3"), manifest().replace("1000", "9" * 30), manifest().replace('"cd"', "1"), manifest().replace('{"name"', '1, {"name"'),
    ])
    def test_refuses_a_release_it_cannot_trust(self, tool: FakeTool, text: str) -> None:
        agent = tool.start()
        tool.exports(text)
        with pytest.raises(PipelineAgentError, match="start again with a new agent"):
            agent.export_sealed(tool.folder / "out", expires_in=timedelta(hours=1), signing_key_file="/k")
        agent.close()
        assert "stop" not in tool.lines("calls")
