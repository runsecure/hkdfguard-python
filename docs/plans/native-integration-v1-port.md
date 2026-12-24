# Plan: port native-integration-v1 and the 0.9.4 changes to Python

**Status:** Draft · **Date:** 2026-12-21 · **Branch:** `feature/AddNativeEncryptDecrypt`

**Sources** (in `hkdfguard-dotnet`, branch `feature/AddNativeEncryptDecrypt`, at `d3d2c76`):

- [`docs/specs/native-integration-v1.md`](../../../hkdfguard-dotnet/docs/specs/native-integration-v1.md):
  the main spec. "§n" below means a section of that spec.
- [`docs/specs/pipeline-names-and-template-escapes-v1.md`](../../../hkdfguard-dotnet/docs/specs/pipeline-names-and-template-escapes-v1.md):
  applies to every port by name. "Names §n" below.
- [`docs/security-review-findings.md`](../../../hkdfguard-dotnet/docs/security-review-findings.md)
  and [`docs/release-notes.md`](../../../hkdfguard-dotnet/docs/release-notes.md): fixes .NET made
  on the same branch, some of which apply to Python too.
- `hkdfguard-native-linux`: `include/hkdfguard.h`, ADR-0003/4/5, `docs/specs/aead-sessions-v1.md`
  and `aead-sessions-v1-vectors.json`.

No other port (Go, Java, Node) has started the native AEAD work, so Python is the second
implementation after .NET.

---

## 1. What changes, in one paragraph

The native library (0.9.4) now does the encryption and decryption. A host's DEK lives only in the
native library; Python passes a service name and a key file path and gets values back. Every
`KeyWrapper` and every KMS key-wrapping package is removed: DEKs reach a host only through the
`hkdfguard wrap` CLI. Each key has one algorithm, AES-256-GCM or ChaCha20-Poly1305. Ephemeral keys
stay as managed in-memory keys by default, with an option for native ephemeral keys (a wrapped
payload the ring holds in memory). The pipeline stays managed, gains ChaCha20-Poly1305, and still
hands its DEK to the CLI. Certificate passwords on Linux come from `hkdfguard protect` files
through a new `NativeSecretSource`. Values on disk are unchanged: `enc::v<n>::<base64>`.

## 2. Package map

| Today (0.9.2) | After (0.9.4) | Notes |
|---|---|---|
| `hkdfguard-abstractions` | same | `AeadAlgorithm`, `EphemeralKeyStorage`, value-form `CryptoProvider` and `CryptoProviderFactory`; `KeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy` removed (§4, §7.1, §8.1, §8.2) |
| `hkdfguard-cryptoprovider-aesgcm256` | **`hkdfguard-cryptoprovider-managed`** | AES-GCM and ChaCha20-Poly1305 sessions, `InMemoryCryptoProvider`, `PipelineDataProtector`. `AesGcmCryptoProvider`, its factory and the refresh loop deleted (§4, §8.4, §9.1) |
| `hkdfguard-keywrapping-v1` | **`hkdfguard-native-interop`** | Loaders (`_linux`, `_macos`, `_windows`, `_elf`, `_unix`, `_win32`), hardening, status table, new AEAD/wrapped/secret bindings. `NativeHkdfKeyWrapperV1` and the wrap/unwrap/open-file bindings deleted (§5) |
| (new) | **`hkdfguard-native`** | `NativeCryptoProviderFactory`, `NativeCryptoProvider`, `NativeSecretSource` (§6, §8.5, §10) |
| `hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` | **deleted** | (§4) |
| `hkdfguard-securefile` | same | `TrustedKeyFile` deleted; `KeyFileTrust`/`TrustedFile` stay for secrets files and certificates only (D13) |
| `hkdfguard-dataencryptionkey` | same | Value form; per-key algorithm; early rotation; key-file age removed (§8.3) |
| `hkdfguard-options` | same | Refresh and age settings removed; `algorithm`, `ephemeral_key_storage`, per-key-file `algorithm` added (§8.3) |
| `hkdfguard-cache*`, `-pipeline*`, `-integration-*`, `-options-certificate`, `-diagnostics` | same | Follow-on changes only: value-form entries, telemetry names, docs |
| `hkdfguard` (metapackage) | same | 25 dependencies become 22 |

Python's ring is synchronous and rotates on a `threading.Thread`, so the spec's `*Async` methods
become plain methods (`open_key_file`, `create_native_ephemeral`, `create_ephemeral`), and KEK
operations for rotation run on the ring's own thread or a worker, never inside a caller's
`encrypt`.

## 3. Phases

Each phase leaves `pytest`, `ruff` and `mypy` green across the workspace. They follow the spec's
§17 order, with the small cross-port spec first because it is independent and ready now.

### Phase A. Pipeline names and template escapes (Names spec)

Independent of everything else; can merge on its own.

- `SecretPipelineWriter`: rules N1–N4 at construction, refusal naming the secret (Names §4.2);
  keep every §4.3 name accepted; case-insensitive collisions (§4.1 rule 5).
- `write_protected_secret_files(folder, *, replace_existing=True)` on the ABC and implementation:
  with `False`, a case-insensitive pre-check after creating the folder, then a no-replace final
  step (`os.link` then unlink of the temp file on POSIX; `os.rename`, which refuses an existing
  target, on Windows), temp file removed on failure (Names §5).
- `ResolvingProtectedCacheCollection`: run a template-source value through the resolver when it
  holds the escape followed by the start sequence (`$${`), not only when it has an item (Names §6).
- Tests: every case in Names §7, each failing without the change.
- Docs: the tar `--keep-old-files` note (Names §5).
- Known gap from the review: Python names its temporary file after the target, so a name near
  255 characters fails to write. Fix here by using a short random temp name.

> The findings document says this was done, uncommitted, in Python. Nothing in this repository
> (branches, stash, working tree) has it, so plan to redo it.

### Phase 0. Compatibility corpus

Before any other change to crypto code (§14.3): a one-off generator run against today's code writes
`corpus-python-0.9.2.json` (fixed DEK; several plaintext lengths including empty and the format
limit; through `DataProtector`, each cache's purpose and `AesGcmPipelineDataProtector`; with names
and AADs), in the same shape as `corpus-dotnet-0.9.2.json`. Commit it, record the source commit,
delete the generator. Offer a copy to `hkdfguard-dotnet`'s `Compatibility/` folder.

### Phase 1. Abstractions, managed keys, ring, and the removals they force (§7, §8.1–§8.4, §4)

1. **Abstractions**
   - `AeadAlgorithm` (`AES_256_GCM = 1`, `CHACHA20_POLY1305 = 2`, the native constants) and
     `EphemeralKeyStorage` (`MANAGED`, `NATIVE`).
   - `CryptoProvider` in the value form: `algorithm`; `encrypt(plaintext, aad, value) -> int`
     (zeroes plaintext on every path); `decrypt(value, aad, result) -> int`;
     `get_value_buffer_length(n)`; `get_max_plaintext_length(m) = max(0, m // 4 * 3 - 28)`.
     The raw-ciphertext members and `get_*_allocation_length` go.
   - `CryptoProviderFactory`: `open_key_file(service, path, algorithm)`,
     `create_native_ephemeral(service, algorithm)`, `create_ephemeral(algorithm)`.
   - `DataEncryptionKey` gains `algorithm`, value-form `encrypt`/`decrypt`, a buffer overload and
     `get_value_buffer_length`. `KeyTrackingValue.value` holds the value (ASCII base64 bytes).
   - `EncryptedFormatProvider.format(key_version, value)`; `parse` adds the canonical-base64 rule
     (padding present, unused trailing bits zero). Python's `b64decode(validate=True)` does not
     check trailing bits, so this needs an explicit check. `get_max_decrypted_length` uses the new
     bound.
   - Remove `KeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy` and their errors.
2. **`hkdfguard-cryptoprovider-managed`** (renamed package and import path)
   - `ChaCha20Poly1305` session beside the AES-GCM one; `K_chacha` derived with `cryptography`'s
     `KBKDFHMAC` (SHA-256, counter mode, `rlen=4`, `llen=4`, `BeforeFixed`,
     label `b"hkdfguard-aead-v1"`, context `b"\x02"`, 32 bytes) (§7.3).
   - Copy `aead-sessions-v1-vectors.json` from `hkdfguard-native-linux` into the tests, with its
     source commit, never edited. Test the KDF against `chachapoly_key`, every `valid` vector for
     both algorithms, every `invalid` one (§14.2). **Gate:** nothing relies on `K_chacha` until
     this passes.
   - `InMemoryCryptoProvider`: random 32-byte DEK, one algorithm, `EncryptionBudget`, base64 in
     and out through zeroed scratch buffers (§8.4).
   - Delete `AesGcmCryptoProvider`, `AesGcmCryptoProviderFactory`, the refresh loop.
   - Telemetry: activity source `hkdfguard.cryptoprovider.managed` (match `hkdfguard-diagnostics`'
     naming), with an `algorithm` attribute; no alias (§12).
3. **Ring and options**
   - `KeyRingBuilder`: add `with_algorithm`, `algorithm=` on `with_key_file` and
     `with_ephemeral_key`, `with_ephemeral_key_storage`. Remove `with_key_wrapper`,
     `with_key_refresh_interval`, `with_max_refresh_failures`, `with_fail_open_on_refresh_failure`,
     `with_key_file_max_age_days`. `build()` does `os.path.abspath` on the string only (D13) and
     refuses one full path at two versions; service name required with key files or native
     ephemeral keys.
   - `DataEncryptionKey` loses its deadline.
   - **Early rotation** (§8.3): an `EncryptionLimitReachedError` on the current ephemeral version
     reports to the ring through an internal callback; the ring starts one rotation on a worker
     thread, merged while one runs, at most once a minute, ignored for superseded versions, also
     for rings without scheduled rotation. The failing call still raises. Log
     `EphemeralKeyRotationStarted`; `trigger` attribute `schedule`/`limit`.
   - `HkdfGuardOptions`: remove `key_refresh_interval`, `max_refresh_failures`,
     `fail_open_on_refresh_failure`, `key_file_max_age_days`; add `algorithm`,
     `ephemeral_key_storage`, per-key-file `algorithm`; validator and `apply_to` follow.
   - Diagnostics: drop the key-file-age and refresh-loop log events (do not reuse their IDs); add
     the native provider's events (suspended, resumed, limit reached, past
     `encrypt_max_age_seconds`, past `max_age_seconds`).
4. **Data protector and caches**: value form throughout; `get_max_*` bounds from
   `get_max_plaintext_length`.
5. **Removals now, not later:** the four KMS key-wrapping packages, `NativeHkdfKeyWrapperV1` and
   its bindings, `TrustedKeyFile`, the KMS how-tos and integration-test how-tos,
   `scripts/provision-vault-transit-test-key.sh`, and their workspace and CI entries.
6. **`hkdfguard-native-interop`** created from `hkdfguard-keywrapping-v1`'s `_interop` with the
   loaders and their tests moved unchanged (§5.1, §14.1). Any loader test that no longer applies
   is removed in its own commit that names it. Add `NativeStatus.FILE_OUTSIDE_ROOTS = -40` and the
   other new statuses with descriptions.

After phase 1, rings of managed ephemeral keys work; nothing can open a key file until phase 2.
Release phases 1 and 2 together.

### Phase 2. Native runtime (§5.2, §5.3, §6, §8.5, §11, §12)

- **Interop public API**: `HkdfGuardNative` with the header constants, `capabilities`
  (export probe: `Aead`, `Secrets`, `Hardening`, `Wrapped`), `library_path`, `library_version`,
  and `encrypt`, `decrypt`, `generate_and_wrap_dek`, `encrypt_wrapped`, `decrypt_wrapped`,
  `release_wrapped_key`, `open_secret_file`, `unwrap_secret`, `describe`. Rules: invalid
  arguments refused in Python first; a missing group returns `NOT_SUPPORTED` without calling C;
  `written` outside `0..len` on `OK` zeroes the output and raises; no Python copy of plaintext or
  a secret.
  - **ctypes buffers:** writable buffers go across with `(c_char * n).from_buffer(...)` so the
    library writes straight into the caller's `bytearray`/`memoryview`. Read-only inputs (AAD, a
    value to decrypt) may be passed as `bytes`; anything secret must already be writable.
  - Minimum library version 0.9.4 on macOS and Windows; on Linux the export probe is the check.
- **`NativeCryptoProviderFactory` / `NativeCryptoProvider`**: §6.1–§6.3 steps exactly; the open
  probe (empty plaintext, AAD `b"HkdfGuard.Native:open"`); process-wide
  `(service, full path) -> algorithm` map under a lock (§7.2); disposal releases nothing for key
  files; logging state per §12.
- **Native ephemeral keys** (§8.5): payload in a private `bytearray`, never exposed or logged;
  `release_wrapped_key` on close, then zero; `PlatformNotSupportedError` at build when `Wrapped`
  is missing, never a fallback.
- **Error mapping**: one table-driven function for §11, used by open, operation and secret paths.
- **Tests**: fake export table and fake factory for every §11 row, zeroing on every path, bad
  `written`; the D13 architecture test (no key-file path reaches `open`, `os.stat`, `Path`,
  `TrustedFile`, `KeyFileTrust` from `dataencryptionkey`, `native` or `options`); native
  integration suite per §14.4, skipping cleanly without a provisioned host.
- **Test hosts**: update `scripts/provision-linux-test-key.sh` and the Windows script to put
  key files beneath a key file root (`/var/lib/hkdfguard/keys/<user>-tests`;
  `C:\HkdfGuardKeys\<user>-tests`; macOS `~/.hkdfguard/python-tests`), and
  `HKDFGUARD_TEST_KEY_FILE_ROOTS=1` for the outside-roots test.

### Phase 3. Pipeline (§9)

- `AesGcmPipelineDataProtector` becomes `PipelineDataProtector(format_provider, key_version,
  algorithm=AeadAlgorithm.AES_256_GCM)` in `hkdfguard-cryptoprovider-managed`.
- No public way to supply a DEK (test over the public surface). Check today's constructor for a
  key parameter and remove it if present.
- `get_key_as_base64` and `write_dek` hand over the DEK, never `K_chacha`; test against an
  independent derivation.
- Writers' docstring examples show the algorithm and the `KeyFiles` entry (version, path,
  algorithm) the pipeline emits.

### Phase 4. Certificate passwords (§10)

- `NativeSecretSource(service_name, protected_secret_files)` in `hkdfguard-native`, a
  `ProtectedReadOnlyCache`: name rule `[a-z0-9._-]{1,64}`, full paths, strict UTF-8 for the `str`
  path, raw bytes for the buffer path, nothing cached, `PlatformNotSupportedError` off Linux
  naming the OS certificate stores.
- `hkdfguard-options-certificate` needs no API change; its README and docstrings show the new
  source.

### Phase 5. Docs, packaging and release (§15)

- New how-tos: `deliver-a-dek.md` (plaintext and signed delivery, key file roots, replay note,
  "Name the secrets") and `protect-a-certificate-password.md`. Update README, getting started,
  every package README. Search for `KeyWrapper`, every KMS wrapper, `key_refresh_interval`,
  `key_file_max_age_days`, `aesgcm256` before publishing.
- Root `pyproject.toml` dependencies, `uv.lock`, `scripts/check-dist.py`, CI and release
  workflows for the renamed, new and removed packages. Version 0.9.4.
- Release notes, mirroring .NET's host requirements: native library 0.9.4, key files wrapped by
  it, key file roots.

### Phase 6. Security-review fixes that apply to Python (separate PRs)

The review covered .NET only; the findings document says the other ports were not reviewed for
these. Check each in Python and fix where it applies:

| Finding | Python area | First step |
|---|---|---|
| M3: remote caches fail after key retirement; `ProtectedCache` values expire with their key | `hkdfguard-cache`, `_protected_cache_base.py`, ring | Reproduce with a ring that retires at once; port `try_evict_retired` and `add_rotation_callback` |
| L2: Vault TLS files bypass `TrustedFile` | `hkdfguard-integration-hashicorpvault` TLS options | Check how CA, client cert and key are read |
| L5: TLS options on a used client | same | Check whether a supplied session/SSL context can be mutated after use |
| L6 and related: secrets in Vault errors; `localhost` loopback | same | Grep messages for `VAULT_ADDR` and response bodies |
| L1: planted libc answers trust checks | `hkdfguard-securefile`, interop | Check how `ctypes` loads libc/kernel32 (`CDLL("libc.so.6")`, `WinDLL`) |
| macOS extended ACLs ignored | `TrustedFile`, macOS loader | Port the allow-write ACL check |
| macOS revocation | macOS loader | Port the second `SecStaticCodeCheckValidity` pass |
| Linux `LD_*` decoded lossily; arm64 `ld.so --list` first line | Linux loader, `_elf.py` | Strict per-entry decode; skip the unnamed first line |
| L9: `python3` without `-I` in provisioning | `scripts/provision-linux-test-key.sh` | One flag |
| L3/L4: certificate key persists in OS key store | `hkdfguard-options-certificate` | Check `_macos_keychain.py` and `_windows_store.py` lifetimes |

## 4. Python-specific risks

- **Zeroing.** `cryptography`'s AEAD objects and `KBKDFHMAC` output keep immutable copies of the
  DEK and `K_chacha`. This already applies to AES-GCM today and is documented in `_session.py`;
  extend that note to ChaCha20-Poly1305. It affects only managed keys; on a host using native
  keys, Python never holds a DEK.
- **ctypes copies.** Any `bytes(...)`, `from_buffer_copy`, or `c_char_p` on a secret makes an
  unzeroable copy. Review every new binding for this.
- **Canonical base64.** It must be enforced by hand (see phase 1).
- **Breaking API.** Removing packages and renaming `aesgcm256` breaks imports for 0.9.2 users.
  It is a pre-release, but PyPI already has the old names (see decisions below).

## 5. Decisions needed

1. **Old PyPI packages.** The four KMS key-wrapping packages, `hkdfguard-keywrapping-v1` and
   `hkdfguard-cryptoprovider-aesgcm256` are already on PyPI. Recommended: leave 0.9.2 as it is,
   publish nothing further under those names, and say so in their READMEs' final release and in
   the release notes. Alternative: a 0.9.4 that only raises `ImportError` pointing at the new
   packages.
2. **Scope of phase 6.** Recommended: run it as separate PRs after phase 5, M3 first, since M3
   breaks production with default settings.
3. **Package names.** Recommended: `hkdfguard-native-interop` (import `hkdfguard.native.interop`)
   and `hkdfguard-native` (import `hkdfguard.native`), mirroring .NET.
