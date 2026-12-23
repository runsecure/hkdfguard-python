"""HkdfGuardOptions: reading configuration, validation, and applying onto a KeyRingBuilder."""

from __future__ import annotations

import json
import os
import tomllib
from datetime import timedelta
from pathlib import Path

import pytest
from hkdfguard.abstractions import AeadAlgorithm, CryptoProvider, CryptoProviderFactory, EphemeralKeyStorage
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider, ManagedCryptoProviderFactory
from hkdfguard.dataencryptionkey import KeyRingBuilder
from hkdfguard.native._factory import _is_fully_qualified as native_rule
from hkdfguard.options import HkdfGuardOptions, KeyFileOptions, OptionsValidationError
from hkdfguard.options._options import _is_fully_qualified

ROOT = Path(os.path.abspath(os.sep)).as_posix()
"""The filesystem's root, fully qualified - ``/``, or ``C:/`` - for key file paths."""


class KeyFileFactory(CryptoProviderFactory):
    """Stands in for the native factory: each key file "opens" as a fresh in-memory key, and the
    path and algorithm asked for are recorded. Python never reads a key file."""

    def __init__(self) -> None:
        self.opened: list[tuple[str, str, AeadAlgorithm]] = []

    def open_key_file(self, service_name: str, path: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        self.opened.append((service_name, path, algorithm))
        return InMemoryCryptoProvider.create(algorithm)

    def create_native_ephemeral(self, service_name: str, algorithm: AeadAlgorithm) -> CryptoProvider:
        return InMemoryCryptoProvider.create(algorithm)

    def create_ephemeral(self, algorithm: AeadAlgorithm) -> CryptoProvider:
        return InMemoryCryptoProvider.create(algorithm)


def finish(builder: KeyRingBuilder, factory: CryptoProviderFactory | None = None) -> KeyRingBuilder:
    return builder.with_crypto_provider_factory(factory if factory is not None else ManagedCryptoProviderFactory())


def valid_options() -> HkdfGuardOptions:
    return HkdfGuardOptions(service_name="my.service", ephemeral_keys=[1])


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    return tmp_path / "wrapped-dek-v1.bin"  # never read: only the native library opens key files


# --- apply_to --------------------------------------------------------------------------------


def test_apply_to_returns_the_same_builder_for_chaining() -> None:
    builder = KeyRingBuilder()
    assert HkdfGuardOptions().apply_to(builder) is builder


def test_apply_to_sets_service_name_algorithm_and_ephemeral_key_storage() -> None:
    builder = HkdfGuardOptions(service_name="my.service", algorithm=AeadAlgorithm.CHACHA20_POLY1305,
                               ephemeral_key_storage=EphemeralKeyStorage.NATIVE).apply_to(KeyRingBuilder())

    assert builder.service_name == "my.service"
    assert builder.algorithm == AeadAlgorithm.CHACHA20_POLY1305
    assert builder.ephemeral_key_storage == EphemeralKeyStorage.NATIVE


def test_apply_to_unset_fields_leave_the_builder_defaults_untouched() -> None:
    builder = HkdfGuardOptions().apply_to(KeyRingBuilder())

    assert builder.service_name is None
    assert builder.algorithm == AeadAlgorithm.AES_256_GCM
    assert builder.ephemeral_key_storage == EphemeralKeyStorage.MANAGED
    assert builder.ephemeral_key_rotation_interval == timedelta(hours=24)
    assert builder.ephemeral_key_retention == KeyRingBuilder.DEFAULT_EPHEMERAL_KEY_RETENTION


def test_apply_to_ephemeral_key_rotation_hours_sets_the_interval() -> None:
    builder = HkdfGuardOptions(ephemeral_key_rotation_hours=6).apply_to(KeyRingBuilder())
    assert builder.ephemeral_key_rotation_interval == timedelta(hours=6)


def test_apply_to_ephemeral_key_retention_hours_sets_the_retention() -> None:
    builder = HkdfGuardOptions(ephemeral_key_retention_hours=48).apply_to(KeyRingBuilder())
    assert builder.ephemeral_key_retention == timedelta(hours=48)


def test_apply_to_disable_ephemeral_key_rotation_turns_it_off() -> None:
    builder = HkdfGuardOptions(disable_ephemeral_key_rotation=True).apply_to(KeyRingBuilder())
    assert builder.ephemeral_key_rotation_interval is None


def test_apply_to_an_option_the_builder_rejects_raises() -> None:
    # apply_to doesn't validate; the builder's own checks still hold.
    with pytest.raises(ValueError, match="rotation interval"):
        HkdfGuardOptions(ephemeral_key_rotation_hours=0).apply_to(KeyRingBuilder())


def test_apply_to_with_ephemeral_keys_registers_each_on_build() -> None:
    with finish(HkdfGuardOptions(ephemeral_keys=[1, 2]).apply_to(KeyRingBuilder())).build() as ring:
        assert ring.current_version == 2


def test_apply_to_with_key_files_registers_each_on_build(key_file: Path) -> None:
    factory = KeyFileFactory()
    options = HkdfGuardOptions(service_name="my.service", key_files=[KeyFileOptions(1, key_file)])
    with finish(options.apply_to(KeyRingBuilder()), factory).build() as ring:
        assert ring.current_version == 1
    assert factory.opened == [("my.service", os.path.abspath(key_file), AeadAlgorithm.AES_256_GCM)]


def test_apply_to_with_key_files_and_ephemeral_keys_the_highest_version_becomes_current(key_file: Path) -> None:
    options = HkdfGuardOptions(service_name="my.service", key_files=[KeyFileOptions(1, str(key_file))], ephemeral_keys=[2])
    with finish(options.apply_to(KeyRingBuilder()), KeyFileFactory()).build() as ring:
        assert ring.current_version == 2


def test_apply_to_gives_each_key_its_algorithm(key_file: Path) -> None:
    factory = KeyFileFactory()
    options = HkdfGuardOptions(service_name="my.service", algorithm=AeadAlgorithm.CHACHA20_POLY1305, ephemeral_keys=[3],
                               key_files=[KeyFileOptions(1, key_file), KeyFileOptions(2, "dek-v2.bin", AeadAlgorithm.AES_256_GCM)])
    with finish(options.apply_to(KeyRingBuilder()), factory).build() as ring:
        assert ring.get(3).algorithm == AeadAlgorithm.CHACHA20_POLY1305
    assert [algorithm for _, _, algorithm in factory.opened] == [AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM]


# --- validate --------------------------------------------------------------------------------


def test_valid_options_have_no_failures() -> None:
    assert valid_options().validate() == []


@pytest.mark.parametrize(("service_name", "reason"), [(".service", "can't start with '.'"), ("my..service", "can't contain '..'"), ("my-service", "U+002D")])
def test_a_service_name_breaking_a_rule_fails_with_the_reason(service_name: str, reason: str) -> None:
    options = valid_options()
    options.service_name = service_name

    assert any(f.startswith("service_name is invalid") and reason in f for f in options.validate())


def test_a_service_name_over_the_limit_fails() -> None:
    options = valid_options()
    options.service_name = "a" * 129
    assert options.validate()


@pytest.mark.parametrize("service_name", [None, "", "   "])
def test_a_missing_service_name_fails(service_name: str | None) -> None:
    options = valid_options()
    options.service_name = service_name
    assert any("service_name" in f for f in options.validate())


def test_no_key_files_or_ephemeral_keys_fails() -> None:
    options = valid_options()
    options.ephemeral_keys = []
    assert any("key file or ephemeral key" in f for f in options.validate())


@pytest.mark.parametrize("path", ["", "   "])
def test_a_key_file_without_a_path_fails(path: str) -> None:
    options = valid_options()
    options.ephemeral_keys = []
    options.key_files = [KeyFileOptions(1, path)]
    assert any("missing a path" in f for f in options.validate())


def test_a_version_registered_twice_across_key_files_and_ephemeral_keys_fails() -> None:
    options = valid_options()
    options.key_files = [KeyFileOptions(1, f"{ROOT}tmp/dek.bin")]
    assert any("Version 1 is registered more than once" in f for f in options.validate())


def test_a_version_repeated_within_ephemeral_keys_fails() -> None:
    options = valid_options()
    options.ephemeral_keys = [1, 1]
    assert any("more than once" in f for f in options.validate())


def test_unique_versions_across_key_files_and_ephemeral_keys_succeed() -> None:
    options = valid_options()
    options.ephemeral_keys = [2]
    options.key_files = [KeyFileOptions(1, f"{ROOT}tmp/dek.bin")]
    assert options.validate() == []


def test_a_key_file_above_every_ephemeral_key_fails_while_rotation_is_on() -> None:
    options = valid_options()
    options.key_files = [KeyFileOptions(5, f"{ROOT}tmp/dek.bin")]
    assert any("key_files version 5 is above every ephemeral key version" in f for f in options.validate())


def test_a_key_file_above_every_ephemeral_key_succeeds_with_rotation_disabled() -> None:
    options = valid_options()
    options.key_files = [KeyFileOptions(5, f"{ROOT}tmp/dek.bin")]
    options.disable_ephemeral_key_rotation = True
    assert options.validate() == []


@pytest.mark.parametrize("hours", [1, 24, HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS])
def test_ephemeral_key_rotation_hours_in_range_succeed(hours: int) -> None:
    options = valid_options()
    options.ephemeral_key_rotation_hours = hours

    assert options.validate() == []
    options.apply_to(KeyRingBuilder())  # and the builder accepts every hour the validation does


@pytest.mark.parametrize("hours", [0, -1, HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS + 1])
def test_ephemeral_key_rotation_hours_out_of_range_fail(hours: int) -> None:
    options = valid_options()
    options.ephemeral_key_rotation_hours = hours
    assert any("ephemeral_key_rotation_hours" in f for f in options.validate())


def test_the_rotation_hour_limit_is_the_builders_limit() -> None:
    limit = timedelta(hours=HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS)
    assert limit <= KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL < limit + timedelta(hours=1)


@pytest.mark.parametrize("hours", [1, 24, HkdfGuardOptions.MAX_EPHEMERAL_KEY_RETENTION_HOURS])
def test_ephemeral_key_retention_hours_in_range_succeed(hours: int) -> None:
    options = valid_options()
    options.ephemeral_key_retention_hours = hours

    assert options.validate() == []
    assert options.apply_to(KeyRingBuilder()).ephemeral_key_retention == timedelta(hours=hours)


@pytest.mark.parametrize("hours", [0, -1, HkdfGuardOptions.MAX_EPHEMERAL_KEY_RETENTION_HOURS + 1])
def test_ephemeral_key_retention_hours_out_of_range_fail(hours: int) -> None:
    options = valid_options()
    options.ephemeral_key_retention_hours = hours
    assert any("ephemeral_key_retention_hours" in f for f in options.validate())


def test_disabling_rotation_while_scheduling_it_fails() -> None:
    options = valid_options()
    options.disable_ephemeral_key_rotation = True
    options.ephemeral_key_rotation_hours = 12
    assert any("disable_ephemeral_key_rotation" in f for f in options.validate())


def test_disabling_rotation_alone_succeeds() -> None:
    options = valid_options()
    options.disable_ephemeral_key_rotation = True
    assert options.validate() == []


def test_validate_reports_every_failure_at_once() -> None:
    failures = HkdfGuardOptions(service_name="bad..name", ephemeral_key_rotation_hours=0, ephemeral_key_retention_hours=0).validate()
    assert len(failures) == 4  # service name, rotation, retention, and no keys


def test_a_key_file_without_a_service_name_fails() -> None:
    options = HkdfGuardOptions(key_files=[KeyFileOptions(1, "dek.bin")])
    assert "service_name is required with key files: it names the KEK they are wrapped under." in options.validate()


def test_native_ephemeral_keys_without_a_service_name_fail() -> None:
    options = HkdfGuardOptions(ephemeral_key_storage=EphemeralKeyStorage.NATIVE, ephemeral_keys=[1])
    assert "service_name is required with native ephemeral keys: it names the KEK they are wrapped under." in options.validate()


@pytest.mark.parametrize("algorithm", list(AeadAlgorithm))
def test_every_algorithm_is_valid(algorithm: AeadAlgorithm) -> None:
    options = valid_options()
    options.algorithm = algorithm
    options.key_files = [KeyFileOptions(0, f"{ROOT}dek.bin", algorithm)]
    assert options.validate() == []


@pytest.mark.parametrize("value", [0, 3, True])
def test_an_unknown_algorithm_fails(value: int) -> None:
    options = valid_options()
    options.algorithm = value  # type: ignore[assignment]
    options.key_files = [KeyFileOptions(0, f"{ROOT}dek.bin", value)]  # type: ignore[arg-type]
    assert options.validate() == ["algorithm must be Aes256Gcm or ChaCha20Poly1305.",
                                  "key_files version 0 has an unknown algorithm; it must be Aes256Gcm or ChaCha20Poly1305."]


@pytest.mark.parametrize("value", [2, -1, False])
def test_an_unknown_ephemeral_key_storage_fails(value: int) -> None:
    options = valid_options()
    options.ephemeral_key_storage = value  # type: ignore[assignment]
    assert options.validate() == ["ephemeral_key_storage must be Managed or Native."]


def test_require_valid_returns_the_same_options() -> None:
    options = valid_options()
    assert options.require_valid() is options


def test_require_valid_raises_with_every_failure() -> None:
    with pytest.raises(OptionsValidationError) as raised:
        HkdfGuardOptions(ephemeral_key_retention_hours=0).require_valid()

    assert len(raised.value.failures) == 3
    assert isinstance(raised.value, ValueError)
    assert "ephemeral_key_retention_hours must be between 1 and 87600." in str(raised.value)


# --- from_mapping ----------------------------------------------------------------------------

DOTNET_APPSETTINGS = f"""
{{
  "HkdfGuard": {{
    "ServiceName": "com.example.orders",
    "Algorithm": "ChaCha20Poly1305",
    "EphemeralKeyStorage": "Native",
    "EphemeralKeyRotationHours": 12,
    "EphemeralKeyRetentionHours": 48,
    "KeyFiles": [ {{ "Version": 1, "Path": "{ROOT}etc/myapp/wrapped-dek-v1.bin", "Algorithm": "Aes256Gcm" }} ],
    "EphemeralKeys": [ 2 ]
  }}
}}
"""


def test_from_mapping_reads_a_dotnet_appsettings_section() -> None:
    options = HkdfGuardOptions.from_mapping(json.loads(DOTNET_APPSETTINGS)["HkdfGuard"])

    assert options == HkdfGuardOptions(service_name="com.example.orders", algorithm=AeadAlgorithm.CHACHA20_POLY1305,
                                       ephemeral_key_storage=EphemeralKeyStorage.NATIVE,
                                       ephemeral_key_rotation_hours=12, ephemeral_key_retention_hours=48,
                                       key_files=[KeyFileOptions(1, f"{ROOT}etc/myapp/wrapped-dek-v1.bin", AeadAlgorithm.AES_256_GCM)],
                                       ephemeral_keys=[2])
    assert options.validate() == []


def test_from_mapping_reads_a_snake_case_toml_table() -> None:
    settings = tomllib.loads(f"""
        [hkdfguard]
        service_name = "com.example.orders"
        algorithm = "chacha20_poly1305"
        ephemeral_key_storage = "managed"
        disable_ephemeral_key_rotation = true
        ephemeral_keys = [1]
        key_files = [{{ version = 2, path = "{ROOT}dek-v2.bin" }}]
    """)

    options = HkdfGuardOptions.from_mapping(settings["hkdfguard"])

    assert options.algorithm == AeadAlgorithm.CHACHA20_POLY1305
    assert options.ephemeral_key_storage == EphemeralKeyStorage.MANAGED
    assert options.disable_ephemeral_key_rotation
    assert options.key_files == [KeyFileOptions(2, f"{ROOT}dek-v2.bin")]
    assert options.validate() == []


def test_from_mapping_matches_keys_ignoring_case_and_underscores() -> None:
    options = HkdfGuardOptions.from_mapping({"SERVICENAME": "a.b", "Ephemeral_Key_Rotation_Hours": 5, "ephemeralkeys": [1]})
    assert (options.service_name, options.ephemeral_key_rotation_hours, options.ephemeral_keys) == ("a.b", 5, [1])


def test_from_mapping_converts_strings_as_ini_files_and_environment_variables_supply_them() -> None:
    options = HkdfGuardOptions.from_mapping({
        "EphemeralKeyRetentionHours": " 60 ", "Algorithm": " 2 ", "EphemeralKeyStorage": "1",
        "DisableEphemeralKeyRotation": "TRUE", "EphemeralKeys": ["1", 2], "KeyFiles": [{"Version": "3", "Path": "k.bin"}],
    })

    assert options.ephemeral_key_retention_hours == 60
    assert options.algorithm == AeadAlgorithm.CHACHA20_POLY1305
    assert options.ephemeral_key_storage == EphemeralKeyStorage.NATIVE
    assert options.disable_ephemeral_key_rotation is True
    assert options.ephemeral_keys == [1, 2]
    assert options.key_files == [KeyFileOptions(3, "k.bin")]


@pytest.mark.parametrize(("value", "expected"), [
    ("Aes256Gcm", AeadAlgorithm.AES_256_GCM), ("aes256gcm", AeadAlgorithm.AES_256_GCM), ("AES_256_GCM", AeadAlgorithm.AES_256_GCM),
    ("ChaCha20Poly1305", AeadAlgorithm.CHACHA20_POLY1305), ("CHACHA20_POLY1305", AeadAlgorithm.CHACHA20_POLY1305),
    (1, AeadAlgorithm.AES_256_GCM), ("2", AeadAlgorithm.CHACHA20_POLY1305), (AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.CHACHA20_POLY1305),
])
def test_from_mapping_reads_an_algorithm_by_name_or_number(value: object, expected: AeadAlgorithm) -> None:
    options = HkdfGuardOptions.from_mapping({"Algorithm": value, "KeyFiles": [{"Version": 1, "Path": "k.bin", "Algorithm": value}]})
    assert options.algorithm == expected
    assert options.key_files[0].algorithm == expected


def test_from_mapping_treats_none_as_unset() -> None:
    options = HkdfGuardOptions.from_mapping(dict.fromkeys(["ServiceName", "Algorithm", "EphemeralKeyStorage", "DisableEphemeralKeyRotation",
                                                           "KeyFiles", "EphemeralKeys"]))
    assert options == HkdfGuardOptions()


def test_from_mapping_of_an_empty_section_is_all_defaults() -> None:
    assert HkdfGuardOptions.from_mapping({}) == HkdfGuardOptions()


def test_from_mapping_accepts_key_file_options_and_path_objects() -> None:
    options = HkdfGuardOptions.from_mapping({"KeyFiles": [KeyFileOptions(1, "a.bin"), {"Version": 2, "Path": Path("b.bin")}]})
    assert options.key_files == [KeyFileOptions(1, "a.bin"), KeyFileOptions(2, Path("b.bin"))]


def test_from_mapping_leaves_validation_to_the_caller() -> None:
    options = HkdfGuardOptions.from_mapping({"EphemeralKeyRotationHours": 0})
    assert any("ephemeral_key_rotation_hours" in f for f in options.validate())


def test_from_mapping_key_file_without_a_path_reads_and_then_fails_validation() -> None:
    options = HkdfGuardOptions.from_mapping({"ServiceName": "a.b", "KeyFiles": [{"Version": 1}]})
    assert options.validate() == ["key_files version 1 is missing a path."]


def test_from_mapping_then_require_valid_then_apply_to_builds_a_ring(key_file: Path) -> None:
    settings = {"ServiceName": "my.service", "KeyFiles": [{"Version": 1, "Path": str(key_file)}], "EphemeralKeys": [2]}

    builder = HkdfGuardOptions.from_mapping(settings).require_valid().apply_to(KeyRingBuilder())
    with finish(builder, KeyFileFactory()).build() as ring:
        assert ring.current_version == 2


@pytest.mark.parametrize(("settings", "message"), [
    ({"ServiceNmae": "a.b"}, r"unknown key 'ServiceNmae'"),
    ({"ServiceName": "a.b", "service_name": "c.d"}, r"'service_name' more than once"),
    ({1: "a.b"}, r"key that is not a string"),
    ({"ServiceName": 5}, r"settings\.service_name must be a string"),
    ({"EphemeralKeyRotationHours": "sixty"}, r"settings\.ephemeral_key_rotation_hours must be an integer"),
    ({"EphemeralKeyRotationHours": 60.5}, r"must be an integer"),
    ({"EphemeralKeyRotationHours": True}, r"must be an integer"),
    ({"DisableEphemeralKeyRotation": "yes"}, r"settings\.disable_ephemeral_key_rotation must be true or false"),
    ({"DisableEphemeralKeyRotation": 1}, r"must be true or false"),
    ({"Algorithm": "AesGcm"}, r"settings\.algorithm must be Aes256Gcm or ChaCha20Poly1305; it is 'AesGcm'"),
    ({"Algorithm": 3}, r"settings\.algorithm must be Aes256Gcm or ChaCha20Poly1305"),
    ({"Algorithm": "0"}, r"settings\.algorithm must be"),
    ({"Algorithm": True}, r"settings\.algorithm must be"),
    ({"EphemeralKeyStorage": "Tpm"}, r"settings\.ephemeral_key_storage must be Managed or Native"),
    ({"KeyFiles": [{"Version": 1, "Path": "a", "Algorithm": "x"}]}, r"settings\.key_files\[0\]\.algorithm must be"),
    ({"EphemeralKeys": "1"}, r"settings\.ephemeral_keys must be a list"),
    ({"EphemeralKeys": 1}, r"must be a list"),
    ({"EphemeralKeys": [1, "x"]}, r"settings\.ephemeral_keys\[1\] must be an integer"),
    ({"KeyFiles": [{"Path": "a.bin"}]}, r"settings\.key_files\[0\] is missing its version"),
    ({"KeyFiles": [{"Version": 1, "Path": 7}]}, r"settings\.key_files\[0\]\.path must be a path"),
    ({"KeyFiles": [{"Version": 1, "Path": "a", "Size": 3}]}, r"settings\.key_files\[0\] has an unknown key 'Size'"),
])
def test_from_mapping_rejects_bad_settings_naming_where(settings: dict[object, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        HkdfGuardOptions.from_mapping(settings)  # type: ignore[arg-type]


@pytest.mark.parametrize(("settings", "message"), [
    (["ServiceName"], r"settings must be a mapping; it is list"),
    ({"KeyFiles": ["a.bin"]}, r"settings\.key_files\[0\] must be a mapping; it is str"),
])
def test_from_mapping_rejects_a_section_that_is_not_a_mapping(settings: object, message: str) -> None:
    with pytest.raises(TypeError, match=message):
        HkdfGuardOptions.from_mapping(settings)  # type: ignore[arg-type]


def test_a_version_outside_the_signed_32_bit_range_is_reported() -> None:
    options = HkdfGuardOptions(service_name="com.example.orders", ephemeral_keys=[2**31, 1], key_files=[KeyFileOptions(-(2**31) - 1, "a.bin")])

    failures = options.validate()

    assert any("Version 2147483648 is outside the signed 32-bit range" in f for f in failures)
    assert any("Version -2147483649 is outside the signed 32-bit range" in f for f in failures)
    assert not any("Version 1 " in f for f in failures)


@pytest.mark.parametrize("path", ["dek.bin", "keys/dek.bin", "./dek.bin", "../dek.bin", "~/dek.bin"])
def test_a_relative_key_file_path_fails(path: str) -> None:
    options = valid_options()
    options.key_files = [KeyFileOptions(0, path)]
    assert options.validate() == [f"key_files version 0 has the path {path!r}, which isn't fully qualified: the file opened would depend "
                                  "on the working directory. Give the full path."]


@pytest.mark.parametrize(("path", "platform", "qualified"), [
    ("/etc/k.bin", "linux", True), ("etc/k.bin", "linux", False), ("C:\\keys\\k.bin", "linux", False),
    ("C:\\keys\\k.bin", "win32", True), ("C:/keys/k.bin", "win32", True), ("C:keys\\k.bin", "win32", False),
    ("\\keys\\k.bin", "win32", False), ("\\\\server\\share\\k.bin", "win32", True), ("/etc/k.bin", "win32", False),
])
def test_a_key_file_path_is_fully_qualified_as_the_native_factory_judges_it(path: str, platform: str, qualified: bool) -> None:
    assert _is_fully_qualified(path, platform) is qualified
    assert native_rule(path, platform) is qualified
