"""The shared writer's contract over an in-memory store, and what only it does: the default key, file
names, its own arguments, the receiver it hands SecretJsonBody."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
from collections.abc import Buffer, Iterator, MutableMapping, Sequence
from pathlib import Path
from typing import ClassVar

import pytest
from hkdfguard import abstractions
from hkdfguard.abstractions import AeadAlgorithm, KeyNotFoundError, PipelineDataProtector
from hkdfguard.cache import FilePerSecretCache, InvalidSecretDataError, SecretJsonBody, SecretValueReceiver
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider
from hkdfguard.cryptoprovider.managed import PipelineDataProtector as ManagedPipelineDataProtector
from hkdfguard.dataencryptionkey import DataEncryptionKey, DefaultFormatProvider
from hkdfguard.dataencryptionkey import KeyRing as DefaultKeyRing
from hkdfguard.pipeline import SecretPipelineWriter, SecretRequest
from hkdfguard.pipeline._writer import _extended_length
from hkdfguard_test_support import current_user_trust, trusted_directory
from pipeline_test_support import KEY_VERSION, RecordingStream, SecretPipelineWriterContract, reveal, run


class FakeStore:
    """A store of secret values by name, as UTF-8 bytes; names are ASCII letters, digits, hyphens, underscores and '/'."""

    def __init__(self) -> None:
        self.secrets: dict[str, bytes] = {}
        self.reads: list[str] = []
        self.fail_with: BaseException | None = None

    @staticmethod
    def is_valid_name(name: str) -> bool:
        return all(c.isascii() and (c.isalnum() or c in "-_/") for c in name)

    def set(self, name: str, value: str) -> None:
        self.secrets[name] = value.encode()


class FakeWriter(SecretPipelineWriter):
    def __init__(self, protector: PipelineDataProtector, secret_names: Sequence[str], store: FakeStore, default_key: str | None = None, *,
                 allow_partial: bool = False) -> None:
        super().__init__(protector, secret_names, FakeStore.is_valid_name, default_key, allow_partial=allow_partial)
        self.store = store
        self.closed = 0

    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        self.store.reads.append(name)
        if self.store.fail_with is not None:
            raise self.store.fail_with
        secret = self.store.secrets.get(name)
        if secret is not None:
            # As a store's writer holds a value: in a bytearray it zeroes.
            plaintext = bytearray(secret)
            try:
                self._protect_secret(plaintext, requests, values)
            finally:
                plaintext[:] = bytes(len(plaintext))

    def close(self) -> None:
        self.closed += 1


class TestSecretPipelineWriter(SecretPipelineWriterContract):
    read_failure: ClassVar[type[BaseException]] = ConnectionError

    @pytest.fixture(autouse=True)
    def _store(self) -> None:
        self.store = FakeStore()

    def create_writer_with(self, protector: PipelineDataProtector, secret_names: Sequence[str], *,
                           allow_partial: bool = False) -> abstractions.SecretPipelineWriter:
        return FakeWriter(protector, secret_names, self.store, allow_partial=allow_partial)

    def set_text(self, name: str, text: str) -> None:
        self.store.set(name, text)

    def set_keys(self, name: str, json: str) -> None:
        self.store.set(name, json)

    def fail_reads(self) -> None:
        self.store.fail_with = ConnectionError("down")

    def reads(self) -> list[str]:
        return self.store.reads

    def test_a_name_without_a_key_reads_the_whole_value_or_the_default_key_when_there_is_one(self) -> None:
        self.store.set("app", '{"value":"s3cret"}')
        with FakeWriter(self.protector, ["app"], self.store) as whole, FakeWriter(self.protector, ["app"], self.store, default_key="value") as by_default:
            whole.pull_secrets()
            by_default.pull_secrets()

            assert self.decrypt(whole.protected_secrets["app"], "app") == '{"value":"s3cret"}'
            assert self.decrypt(by_default.protected_secrets["app"], "app") == "s3cret"

    def test_a_secret_is_read_once_for_its_whole_value_and_its_keys(self) -> None:
        self.store.set("prod/app", '{"user":"app"}')
        with FakeWriter(self.protector, ["prod/app", "prod/app#user"], self.store) as writer:
            writer.pull_secrets()

            assert self.store.reads == ["prod/app"]
            assert self.decrypt(writer.protected_secrets["prod__app"], "prod__app") == '{"user":"app"}'
            assert self.decrypt(writer.protected_secrets["prod__app__user"], "prod__app__user") == "app"

    def test_a_value_that_isnt_utf8_text_is_refused(self) -> None:
        self.store.secrets["binary"] = bytes([0xFF, 0xFE, 0x00, 0x80])
        with FakeWriter(self.protector, ["binary"], self.store) as writer:
            with pytest.raises(InvalidSecretDataError, match="UTF-8"):
                writer.pull_secrets()
            assert len(writer.protected_secrets) == 0

    def test_a_key_whose_value_isnt_utf8_text_is_refused(self) -> None:
        # The JSON reader hands a string's unescaped bytes over as they are; the writer checks them.
        self.store.secrets["app"] = b'{"key":"' + bytes([0xFF]) + b'"}'
        with FakeWriter(self.protector, ["app#key"], self.store) as writer, pytest.raises(InvalidSecretDataError, match="UTF-8"):
            writer.pull_secrets()

    def test_a_whitespace_value_holds_no_keys(self) -> None:
        self.store.set("blank", "   ")
        with FakeWriter(self.protector, ["blank#key"], self.store) as writer, pytest.raises(KeyNotFoundError):
            writer.pull_secrets()

    def test_through_the_interface_closing_closes_the_store(self) -> None:
        writer = FakeWriter(self.protector, ["app"], self.store)
        interface: abstractions.SecretPipelineWriter = writer
        with interface:
            pass

        assert writer.closed == 1

    @pytest.mark.parametrize(("secret_name", "file_name"), [("prod/app#password", "prod__app__password"), ("prod/app", "prod__app"), ("app", "app")])
    def test_get_file_name_replaces_each_separator(self, secret_name: str, file_name: str) -> None:
        assert SecretPipelineWriter.get_file_name(secret_name) == file_name

    def test_names_mapping_to_one_file_name_are_refused(self) -> None:
        with pytest.raises(ValueError, match="as another secret named is"):
            FakeWriter(self.protector, ["a/b", "a#b"], self.store)
        with pytest.raises(ValueError, match="as another secret named is"):
            FakeWriter(self.protector, ["item", "ITEM"], self.store)
        with pytest.raises(ValueError, match="as another secret named is"):
            FakeWriter(self.protector, ["a/b", "A#B"], self.store)

    # pipeline-names-and-template-escapes-v1 §4.2: each rule's "Examples refused".
    @pytest.mark.parametrize(("secret_name", "rule"), [
        ("a__b", "holds '__'"), ("a/b__c", "holds '__'"), ("a#b__c", "holds '__'"),
        ("a_/b", "has '_' beside"), ("a/_b", "has '_' beside"), ("a_#b", "has '_' beside"), ("a#_b", "has '_' beside"),
        ("/a", "empty part"), ("a/", "empty part"), ("a//b", "empty part"), ("a/#b", "empty part"),
        ("a#b/c", "in its key"), ("a#b#c", "in its key"),
    ])
    def test_a_name_that_could_share_its_file_name_with_another_is_refused_naming_it(self, secret_name: str, rule: str) -> None:
        with pytest.raises(ValueError, match=rule) as refused:
            FakeWriter(self.protector, [secret_name], self.store)
        assert f"'{secret_name}'" in str(refused.value)

    # pipeline-names-and-template-escapes-v1 §4.3: '_' not beside a separator is the name's own.
    @pytest.mark.parametrize(("secret_name", "file_name"), [
        ("a_b", "a_b"), ("_a/b", "_a__b"), ("a/b_", "a__b_"), ("a_b/c_d#e_f", "a_b__c_d__e_f"), ("prod/app#password", "prod__app__password"),
    ])
    def test_a_name_with_its_own_underscores_is_accepted(self, secret_name: str, file_name: str) -> None:
        with FakeWriter(self.protector, [secret_name], self.store) as writer:
            assert [request.file_name for requests in writer._requests.values() for request in requests] == [file_name]

    def test_the_default_key_isnt_held_to_the_key_rules(self) -> None:
        # N4 covers only a key written in the name; the default key's own rule is unchanged.
        FakeWriter(self.protector, ["a/b"], self.store, default_key="x/y")

    def test_without_replace_existing_a_folder_holding_a_file_in_any_case_gets_nothing(self, tmp_path: Path) -> None:
        (tmp_path / "ITEM").write_bytes(b"enc::v1::theirs")
        self.store.set("item", "mine")
        self.store.set("other", "mine too")
        with FakeWriter(self.protector, ["item", "other"], self.store) as writer:
            writer.pull_secrets()

            with pytest.raises(FileExistsError, match="ITEM") as refused:
                writer.write_protected_secret_files(tmp_path, replace_existing=False)

        assert "nothing was written" in str(refused.value)
        assert [path.name for path in tmp_path.iterdir()] == ["ITEM"]
        assert (tmp_path / "ITEM").read_bytes() == b"enc::v1::theirs"

    def test_without_replace_existing_a_folder_holding_a_link_or_folder_by_the_name_gets_nothing(self, tmp_path: Path) -> None:
        (tmp_path / "item").mkdir()
        self.store.set("item", "mine")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            with pytest.raises(FileExistsError):
                writer.write_protected_secret_files(tmp_path, replace_existing=False)
            if sys.platform != "win32":
                (tmp_path / "item").rmdir()
                (tmp_path / "item").symlink_to(tmp_path / "nowhere")  # dangling
                with pytest.raises(FileExistsError):
                    writer.write_protected_secret_files(tmp_path, replace_existing=False)
                assert (tmp_path / "item").is_symlink()
                assert not (tmp_path / "nowhere").exists()

    def test_without_replace_existing_the_second_of_a_b_and_a_hash_b_is_refused(self, tmp_path: Path) -> None:
        # a/b (the secret at a/b) and a#b (key b of the secret a) both write a__b: two runs sharing
        # a folder can't replace each other's.
        self.store.set("a/b", "first")
        self.store.set("a", '{"b": "second"}')
        with FakeWriter(self.protector, ["a/b"], self.store) as first:
            first.pull_secrets()
            first.write_protected_secret_files(tmp_path, replace_existing=False)
        with FakeWriter(self.protector, ["a#b"], self.store) as second:
            second.pull_secrets()
            with pytest.raises(FileExistsError, match="a__b"):
                second.write_protected_secret_files(tmp_path, replace_existing=False)

        assert [path.name for path in tmp_path.iterdir()] == ["a__b"]
        assert reveal(self.protector, (tmp_path / "a__b").read_text(), "a__b") == "first"

    def test_without_replace_existing_an_empty_folder_gets_every_file(self, tmp_path: Path) -> None:
        self.store.set("item", "one")
        self.store.set("prod/app", '{"password": "two"}')
        with FakeWriter(self.protector, ["item", "prod/app#password"], self.store) as writer:
            writer.pull_secrets()
            writer.write_protected_secret_files(tmp_path / "new", replace_existing=False)

        assert sorted(path.name for path in (tmp_path / "new").iterdir()) == ["item", "prod__app__password"]
        assert reveal(self.protector, (tmp_path / "new" / "item").read_text(), "item") == "one"
        assert reveal(self.protector, (tmp_path / "new" / "prod__app__password").read_text(), "prod__app__password") == "two"

    def test_without_replace_existing_a_file_appearing_after_the_check_isnt_replaced(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.store.set("item", "mine")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            fsync = os.fsync

            def appear(descriptor: int) -> None:
                # Between the folder check and the final move: another run writes the same file.
                fsync(descriptor)
                (tmp_path / "item").write_bytes(b"enc::v1::theirs")

            monkeypatch.setattr(os, "fsync", appear)  # the writer flushes each file to disk through it
            with pytest.raises(FileExistsError, match="appeared"):
                writer.write_protected_secret_files(tmp_path, replace_existing=False)

        assert [path.name for path in tmp_path.iterdir()] == ["item"]  # and no temporary file
        assert (tmp_path / "item").read_bytes() == b"enc::v1::theirs"

    def test_by_default_writing_twice_into_one_folder_replaces_each_file(self, tmp_path: Path) -> None:
        self.store.set("item", "first")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            writer.write_protected_secret_files(tmp_path)
            self.store.set("item", "second")
            writer.pull_secrets()
            writer.write_protected_secret_files(tmp_path)

        assert [path.name for path in tmp_path.iterdir()] == ["item"]
        assert reveal(self.protector, (tmp_path / "item").read_text(), "item") == "second"

    @pytest.mark.skipif(sys.platform == "win32", reason="symbolic links need a privilege on Windows")
    def test_a_folder_that_is_a_symbolic_link_is_refused_and_nothing_is_written_through_it(self, tmp_path: Path) -> None:
        # A link planted where the folder will be would send the files wherever it points.
        target = tmp_path / "elsewhere"
        target.mkdir()
        (tmp_path / "out").symlink_to(target)
        self.store.set("item", "value")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            with pytest.raises(PermissionError, match="symbolic link"):
                writer.write_protected_secret_files(tmp_path / "out")
            with pytest.raises(PermissionError, match="symbolic link"):
                writer.write_json_secrets(tmp_path / "out" / "secrets.json")
        assert list(target.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="owners are POSIX uids")
    def test_a_folder_owned_by_another_user_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.store.set("item", "value")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            # The folder is this user's: seen as another's by a process running as someone else.
            monkeypatch.setattr(os, "geteuid", lambda: os.stat(tmp_path).st_uid + 1)
            with pytest.raises(PermissionError, match="belongs to another user"):
                writer.write_protected_secret_files(tmp_path)
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_new_folders_are_writable_by_their_owner_only_whatever_the_umask(self, tmp_path: Path) -> None:
        self.store.set("item", "value")
        previous = os.umask(0o002)
        try:
            with FakeWriter(self.protector, ["item"], self.store) as writer:
                writer.pull_secrets()
                writer.write_protected_secret_files(tmp_path / "a" / "b" / "c")
        finally:
            os.umask(previous)
        for folder in ("a", "a/b", "a/b/c"):
            assert stat.S_IMODE((tmp_path / folder).stat().st_mode) == 0o755

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    @pytest.mark.parametrize("mode", [0o770, 0o777, 0o1777])
    def test_a_folder_others_could_change_is_refused_and_nothing_is_written(self, tmp_path: Path, mode: int) -> None:
        shared = tmp_path / "shared"
        (shared / "below").mkdir(parents=True)
        shared.chmod(mode)
        self.store.set("item", "value")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            for folder in (shared, shared / "below"):
                with pytest.raises(PermissionError, match="writable by"):
                    writer.write_protected_secret_files(folder)
                with pytest.raises(PermissionError, match="writable by"):
                    writer.write_json_secrets(folder / "secrets.json")
            assert [path.name for path in shared.rglob("*")] == ["below"]
            shared.chmod(0o755)
            writer.write_protected_secret_files(shared / "below")
        assert (shared / "below" / "item").exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_no_folder_is_created_below_one_others_could_change(self, tmp_path: Path) -> None:
        # Whoever can change it could put a link there, and have folders made wherever it leads.
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        self.store.set("item", "value")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            with pytest.raises(PermissionError, match="writable by"):
                writer.write_protected_secret_files(shared / "a" / "b")
            with pytest.raises(PermissionError, match="writable by"):
                writer.write_json_secrets(shared / "a" / "b" / "secrets.json")
            assert list(shared.iterdir()) == []

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_a_new_folder_is_created_with_an_explicit_mode(self, tmp_path: Path) -> None:
        self.store.set("item", "value")
        previous = os.umask(0)
        try:
            with FakeWriter(self.protector, ["item"], self.store) as writer:
                writer.pull_secrets()
                writer.write_protected_secret_files(tmp_path / "new")
        finally:
            os.umask(previous)
        assert (tmp_path / "new").stat().st_mode & 0o777 == 0o755

    def test_a_write_that_fails_part_way_leaves_the_folder_as_it_was(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from hkdfguard.pipeline import _writer

        for name in ("a", "b", "c"):
            self.store.set(name, f"first-{name}")
        with FakeWriter(self.protector, ["a", "b", "c"], self.store) as writer:
            writer.pull_secrets()
            writer.write_protected_secret_files(tmp_path)
            first = {path.name: path.read_text() for path in tmp_path.iterdir()}

            for name in ("a", "b", "c"):
                self.store.set(name, f"second-{name}")
            writer.pull_secrets()
            staged = _writer._Folder.stage
            calls = [0]

            def fail_on_the_third(folder: object, data: Buffer) -> str:
                calls[0] += 1
                if calls[0] == 3:
                    raise OSError(28, "No space left on device")
                return staged(folder, data)  # type: ignore[arg-type]

            monkeypatch.setattr(_writer._Folder, "stage", fail_on_the_third)
            with pytest.raises(OSError, match="No space left"):
                writer.write_protected_secret_files(tmp_path)

        # Every file still the first release's, and no staged file left behind.
        assert {path.name: path.read_text() for path in tmp_path.iterdir()} == first

    def test_a_file_name_at_the_length_limit_is_written(self, tmp_path: Path) -> None:
        # The temporary file's name is short, so it fits wherever the file's own name does.
        name = "a" * 255
        self.store.set(name, "long")
        with FakeWriter(self.protector, [name], self.store) as writer:
            writer.pull_secrets()
            writer.write_protected_secret_files(tmp_path)
            writer.write_protected_secret_files(tmp_path / "guarded", replace_existing=False)

        # Read back as the writer wrote them: on Windows, past MAX_PATH, through the extended-length form.
        folder = Path(_extended_length(str(tmp_path)))
        assert reveal(self.protector, (folder / name).read_text(), name) == "long"
        assert reveal(self.protector, (folder / "guarded" / name).read_text(), name) == "long"

    @pytest.mark.parametrize(("platform", "path", "expected"), [
        ("win32", "C:\\keys\\a", "\\\\?\\C:\\keys\\a"),
        ("win32", "\\\\server\\share\\a", "\\\\?\\UNC\\server\\share\\a"),
        ("win32", "\\\\?\\C:\\keys\\a", "\\\\?\\C:\\keys\\a"),
        ("win32", "\\\\.\\pipe\\a", "\\\\.\\pipe\\a"),
        ("linux", "/etc/keys/a", "/etc/keys/a"),
    ])
    def test_files_are_written_through_extended_length_paths_on_windows(self, platform: str, path: str, expected: str) -> None:
        assert _extended_length(path, platform) == expected

    def test_a_name_too_long_for_a_file_is_refused(self) -> None:
        FakeWriter(self.protector, ["a" * 255], self.store)
        with pytest.raises(ValueError, match="1-255"):
            FakeWriter(self.protector, ["a" * 256], self.store)

    def test_the_constructor_checks_the_default_key_and_the_name_rule(self) -> None:
        with pytest.raises(TypeError):
            SecretPipelineWriter.get_file_name(None)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            FakeWriter(self.protector, ["app"], self.store, default_key="")
        with pytest.raises(ValueError):
            FakeWriter(self.protector, ["app"], self.store, default_key="a#b")
        with pytest.raises(TypeError):
            NullRuleWriter(self.protector)
        with pytest.raises(TypeError):
            FakeWriter(self.protector, ["app", 1], self.store)  # type: ignore[list-item]

    def test_the_list_is_copied(self) -> None:
        self.store.set("item", "s3cret")
        names = ["item"]
        with FakeWriter(self.protector, names, self.store) as writer:
            names.append("other")

            writer.pull_secrets()

            assert list(writer.protected_secrets) == ["item"]

    def test_the_requests_are_the_names_as_given_with_their_key_and_file_name(self) -> None:
        seen: list[Sequence[SecretRequest]] = []

        class Recording(FakeWriter):
            def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
                seen.append(requests)

        with Recording(self.protector, ["prod/app", "prod/app#user", "other"], self.store, default_key="value") as writer, pytest.raises(KeyNotFoundError):
            writer.pull_secrets()

        assert seen == [[SecretRequest("prod/app", "value", "prod__app"), SecretRequest("prod/app#user", "user", "prod__app__user")],
                        [SecretRequest("other", "value", "other")]]

    def test_a_read_adding_a_value_for_no_request_of_its_own_adds_nothing(self) -> None:
        class Stray(FakeWriter):
            def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
                values["other"] = "enc::v3::stray"

        with Stray(self.protector, ["item"], self.store) as writer, pytest.raises(KeyNotFoundError):
            writer.pull_secrets()
        assert len(writer.protected_secrets) == 0

    def test_a_write_that_fails_part_way_leaves_the_old_file_whole_and_nothing_else(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        # Each file is written beside its target and renamed over it, so a failure - a full disk, a
        # crash - leaves either the old file or the new one, never half of one, and no stray file.
        self.store.set("item", "new value")
        (tmp_path / "item").write_bytes(b"enc::v1::old")
        (tmp_path / "secrets.json").write_bytes(b"{}")
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()

            def fail(_: int) -> None:
                raise OSError("No space left on device")

            monkeypatch.setattr(os, "fsync", fail)  # the writer flushes each file to disk through it
            with pytest.raises(OSError, match="No space"):
                writer.write_protected_secret_files(tmp_path)
            with pytest.raises(OSError, match="No space"):
                writer.write_json_secrets(tmp_path / "secrets.json")
            assert sorted(path.name for path in tmp_path.iterdir()) == ["item", "secrets.json"]
            assert (tmp_path / "item").read_bytes() == b"enc::v1::old"
            assert (tmp_path / "secrets.json").read_bytes() == b"{}"

            monkeypatch.undo()
            writer.write_protected_secret_files(tmp_path)
            writer.write_json_secrets(tmp_path / "secrets.json")
        assert sorted(path.name for path in tmp_path.iterdir()) == ["item", "secrets.json"]
        assert (tmp_path / "item").read_bytes().startswith(b"enc::v")
        assert (tmp_path / "item").read_bytes() != b"enc::v1::old"
        if sys.platform != "win32":
            # rw-r--r-- less the umask: never writable by group or others, as FilePerSecretCache requires.
            assert (tmp_path / "item").stat().st_mode & 0o022 == 0

    def test_the_json_and_the_tar_list_file_names_in_ordinal_order_capitals_first(self) -> None:
        for name in ("b", "B-2", "a", "A-1", "prod/x"):
            self.store.set(name, name)
        with FakeWriter(self.protector, ["b", "B-2", "a", "A-1", "prod/x"], self.store) as writer:
            writer.pull_secrets()
            stream = RecordingStream()

            writer.write_json_secrets_to_stream(stream)
            writer.write_protected_secret_files_to_stream(tar_stream := RecordingStream())

        assert list(json.loads(stream.data)) == ["A-1", "B-2", "a", "b", "prod__x"]
        with tarfile.open(fileobj=io.BytesIO(tar_stream.data), mode="r:") as tar:
            assert tar.getnames() == ["A-1", "B-2", "a", "b", "prod__x"]

    def test_a_real_tar_unpacks_the_stream_from_popen_into_the_folder_file_per_secret_cache_reads(self) -> None:
        tar = system_tar()
        self.store.set("db-login", '{"password":"pässwörd"}')
        self.store.set("api-key", "key")
        with FakeWriter(self.protector, ["db-login#password", "api-key"], self.store) as writer, trusted_directory() as folder:
            writer.pull_secrets()
            # Unbuffered, as for the key: nothing is copied into a buffer of Popen's own.
            with subprocess.Popen([tar, "-x", "--no-same-owner", "-f", "-", "-C", str(folder)], stdin=subprocess.PIPE, bufsize=0) as process:
                assert process.stdin is not None
                writer.write_protected_secret_files_to_stream(process.stdin)
                process.stdin.close()
            assert process.returncode == 0

            assert sorted(os.listdir(folder)) == ["api-key", "db-login__password"]
            self.assert_cache_reads(folder, {"api-key": "key", "db-login__password": "pässwörd"})

    def test_a_real_tar_unpacks_the_stream_from_asyncio_into_the_folder_file_per_secret_cache_reads(self) -> None:
        tar = system_tar()
        self.store.set("db-login", '{"password":"pässwörd"}')
        with FakeWriter(self.protector, ["db-login#password"], self.store) as writer, trusted_directory() as folder:
            writer.pull_secrets()

            async def unpack() -> int:
                process = await asyncio.create_subprocess_exec(tar, "-x", "--no-same-owner", "-f", "-", "-C", str(folder), stdin=asyncio.subprocess.PIPE)
                assert process.stdin is not None
                await writer.write_protected_secret_files_async(process.stdin)
                process.stdin.close()
                await process.stdin.wait_closed()
                return await process.wait()

            assert run(unpack()) == 0
            self.assert_cache_reads(folder, {"db-login__password": "pässwörd"})

    def test_the_json_reaches_a_real_process_from_popen_and_from_asyncio_as_the_file_holds_it(self, tmp_path: Path) -> None:
        self.store.set("item", "s3cret")
        # Copies its standard input to a file, as tee would.
        copy = ["-I", "-c", "import shutil, sys; shutil.copyfileobj(sys.stdin.buffer, open(sys.argv[1], 'wb'))"]
        with FakeWriter(self.protector, ["item"], self.store) as writer:
            writer.pull_secrets()
            writer.write_json_secrets(tmp_path / "expected.json")

            with subprocess.Popen([sys.executable, *copy, str(tmp_path / "popen.json")], stdin=subprocess.PIPE) as process:
                assert process.stdin is not None
                writer.write_json_secrets_to_stream(process.stdin)
                process.stdin.close()

            async def tee() -> int:
                process = await asyncio.create_subprocess_exec(sys.executable, *copy, str(tmp_path / "asyncio.json"), stdin=asyncio.subprocess.PIPE)
                assert process.stdin is not None
                await writer.write_json_secrets_async(process.stdin)
                process.stdin.close()
                return await process.wait()

            assert run(tee()) == 0

        expected = (tmp_path / "expected.json").read_bytes()
        assert (tmp_path / "popen.json").read_bytes() == expected
        assert (tmp_path / "asyncio.json").read_bytes() == expected

    def assert_cache_reads(self, folder: Path, expected: dict[str, str]) -> None:
        """FilePerSecretCache over ``folder``, with a ring holding the protector's key as it will once wrapped and registered."""
        key = bytearray(base64.b64decode(bytes(self.protector.get_key_as_base64())))
        with DefaultKeyRing(DefaultFormatProvider()) as ring:
            ring.add(KEY_VERSION, DataEncryptionKey(InMemoryCryptoProvider._from_dek(AeadAlgorithm.AES_256_GCM, bytearray(key))))
            cache = FilePerSecretCache(folder, current_user_trust(), ring, DefaultFormatProvider())
            for name, value in expected.items():
                result = bytearray(64)
                assert result[:cache.decrypt(name, result)].decode() == value


def system_tar() -> str:
    """The operating system's own tar - bsdtar on Windows (System32\\tar.exe) and macOS, usually GNU tar on Linux; skips the test without one."""
    if sys.platform == "win32":
        system32 = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "tar.exe")
        path = system32 if os.path.isfile(system32) else None
    else:
        path = shutil.which("tar")
    if path is None:
        pytest.skip("No tar to unpack with.")
    return path


class TestReceiver:
    """The receiver a store's writer hands SecretJsonBody, as the AWS, Azure and Vault writers use it."""

    @pytest.fixture
    def writer(self) -> Iterator[FakeWriter]:
        with ManagedPipelineDataProtector(DefaultFormatProvider(), 3) as protector:
            yield FakeWriter(protector, ["app", "app#user", "app#port"], FakeStore())

    @staticmethod
    def requests(writer: FakeWriter) -> list[SecretRequest]:
        return writer._requests["app"]

    def test_a_text_value_is_encrypted_whole_and_by_key_and_its_buffer_zeroed(self, writer: FakeWriter) -> None:
        values: dict[str, str] = {}
        receiver = writer._receiver(self.requests(writer), values)
        assert isinstance(receiver, SecretValueReceiver)

        redacted = SecretJsonBody.capture(b'{"SecretString":"{\\"user\\":\\"app\\",\\"port\\":5432}"}', receiver, "SecretString")

        assert redacted == b'{"SecretString":""}'
        assert sorted(values) == ["app", "app__port", "app__user"]
        assert isinstance(writer._protector, ManagedPipelineDataProtector)
        assert reveal(writer._protector, values["app"], "app") == '{"user":"app","port":5432}'
        assert reveal(writer._protector, values["app__port"], "app__port") == "5432"

    def test_each_key_of_an_object_is_encrypted_only_when_asked_for(self, writer: FakeWriter) -> None:
        values: dict[str, str] = {}
        SecretJsonBody.capture_keys(b'{"data":{"user":"app","unasked":"x","port":""}}', writer._receiver(self.requests(writer), values), ["data"])

        assert list(values) == ["app__user"]

    def test_a_binary_value_is_refused_and_zeroed(self, writer: FakeWriter) -> None:
        receiver = writer._receiver(self.requests(writer), {}, binary="SecretBinary")
        with pytest.raises(InvalidSecretDataError, match="A SecretBinary can't be protected"):
            SecretJsonBody.capture(b'{"SecretBinary":"AQID"}', receiver, "SecretString", "SecretBinary")

        buffer = bytearray(b"\x01\x02")
        with pytest.raises(InvalidSecretDataError, match="A binary value"):
            writer._receiver(self.requests(writer), {}).set_bytes(buffer)
        assert buffer == bytearray(2)

    def test_every_buffer_handed_over_is_zeroed_even_when_refused(self, writer: FakeWriter) -> None:
        receiver = writer._receiver(self.requests(writer), {})
        text = bytearray(b'{"user":"app"}')
        receiver.set_bytes_with_json_keys(text)
        assert text == bytearray(len(text))

        invalid = bytearray(b"\xff")
        with pytest.raises(InvalidSecretDataError):
            receiver.set_key_bytes("user", invalid)
        assert invalid == bytearray(1)

        unasked = bytearray(b"x")
        receiver.set_key_bytes("unasked", unasked)
        assert unasked == bytearray(1)


class NullRuleWriter(SecretPipelineWriter):
    def __init__(self, protector: PipelineDataProtector) -> None:
        super().__init__(protector, ["app"], None)  # type: ignore[arg-type]

    def _read_secret(self, name: str, requests: Sequence[SecretRequest], values: MutableMapping[str, str]) -> None:
        pass


def test_a_buffer_is_handed_to_the_protector_as_it_is_never_as_a_str() -> None:
    handed: list[object] = []

    class Spy(ManagedPipelineDataProtector):
        def encrypt(self, plaintext: str | Buffer, secret_identifier: str) -> str:
            handed.append(plaintext)
            return super().encrypt(plaintext, secret_identifier)

    store = FakeStore()
    store.set("app", '{"user":"app"}')
    with Spy(DefaultFormatProvider(), 3) as protector, FakeWriter(protector, ["app", "app#user"], store) as writer:
        writer.pull_secrets()

    assert len(handed) == 2
    assert not any(isinstance(plaintext, (str, bytes)) for plaintext in handed)


@pytest.fixture
def protector() -> Iterator[ManagedPipelineDataProtector]:
    with ManagedPipelineDataProtector(DefaultFormatProvider(), KEY_VERSION) as made:
        yield made


class _ShortWrites:
    """A raw pipe's write as a signal interrupts it: at most ``chunk`` bytes taken each call."""

    def __init__(self, chunk: int, stall_after: int | None = None) -> None:
        self.chunk = chunk
        self.stall_after = stall_after
        self.data = bytearray()

    def write(self, data: Buffer, /) -> int:
        if self.stall_after is not None and len(self.data) >= self.stall_after:
            return 0
        taken = bytes(memoryview(data)[:self.chunk])
        self.data += taken
        return len(taken)

    def flush(self) -> None:
        pass


def test_a_short_write_is_continued_until_the_whole_archive_is_written(protector: PipelineDataProtector) -> None:
    store = FakeStore()
    names = [f"secret-{i}" for i in range(40)]
    for name in names:
        store.set(name, "v" * 200)
    with FakeWriter(protector, names, store) as writer:
        writer.pull_secrets()
        tar_stream = _ShortWrites(4096)
        writer.write_protected_secret_files_to_stream(tar_stream)
        json_stream = _ShortWrites(100)
        writer.write_json_secrets_to_stream(json_stream)
        whole = RecordingStream()
        writer.write_json_secrets_to_stream(whole)

    with tarfile.open(fileobj=io.BytesIO(bytes(tar_stream.data)), mode="r:") as tar:
        assert sorted(member.name for member in tar.getmembers()) == sorted(names)
    assert bytes(json_stream.data) == bytes(whole.data)


def test_a_stream_that_stops_taking_bytes_fails_the_write(protector: PipelineDataProtector) -> None:
    store = FakeStore()
    store.set("item", "v" * 1000)
    with FakeWriter(protector, ["item"], store) as writer:
        writer.pull_secrets()
        with pytest.raises(OSError, match="none of the rest"):
            writer.write_json_secrets_to_stream(_ShortWrites(100, stall_after=300))


@pytest.mark.skipif(sys.platform == "win32", reason="signals and raw pipes as on Linux and macOS")
def test_a_raw_pipe_interrupted_by_a_signal_still_delivers_the_whole_archive(protector: PipelineDataProtector) -> None:
    # As the review reproduced: bufsize=0 makes stdin a raw FileIO, whose write returns a partial
    # count when a signal with a Python handler arrives mid-write.
    import signal

    store = FakeStore()
    names = [f"secret-{i}" for i in range(400)]
    for name in names:
        store.set(name, "v" * 500)
    reader = "import sys, time; time.sleep(0.3); data = sys.stdin.buffer.read(); sys.stdout.write(str(len(data)))"
    previous = signal.signal(signal.SIGALRM, lambda *_: None)
    signal.setitimer(signal.ITIMER_REAL, 0.05, 0.05)
    try:
        with FakeWriter(protector, names, store) as writer, subprocess.Popen([sys.executable, "-I", "-c", reader], stdin=subprocess.PIPE,
                                                                             stdout=subprocess.PIPE, bufsize=0) as child:
            writer.pull_secrets()
            assert child.stdin is not None
            expected = len(writer._tar_secret_files())
            writer.write_protected_secret_files_to_stream(child.stdin)
            child.stdin.close()
            # Not communicate(): Python 3.12's flushes stdin, which is closed now, and raises.
            assert child.stdout is not None
            received = int(child.stdout.read())
            child.wait()
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    assert child.returncode == 0
    assert received == expected
