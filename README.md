# hkdfguard-python

HkdfGuard Secrets Protection library for Python - the Python port of
[hkdfguard-dotnet](https://github.com/runsecure/hkdfguard-dotnet), alongside
[hkdfguard-java](https://github.com/runsecure/hkdfguard-java). Values encrypted by any of the three
decrypt with the others: the wire format, AAD rules, value form (AES-256-GCM or ChaCha20-Poly1305),
span/metric names and log event ids are identical.

Requires **Python 3.12** or later. Cryptography is [`cryptography`](https://cryptography.io);
telemetry is the OpenTelemetry API; logging is the standard `logging` module; native library calls,
and the Windows file checks, use `ctypes`; the secret stores are reached through `botocore` (AWS
Secrets Manager), `azure-keyvault-secrets` (Azure Key Vault), `google-cloud-secret-manager` (Google
Cloud Secret Manager) and the standard library's `http.client` (HashiCorp Vault).

On a host, the native HkdfGuard library (0.9.4 or later) holds every key file's DEK in its own
protected memory: Python hands it the path and never reads the key file or sees the DEK. A
deployment pipeline encrypts the secrets under a DEK of its own and delivers that DEK to the host's
`hkdfguard` tool, which wraps it into a key file - see
[Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md). What changed in 0.9.4, and
what a host needs, is in the [release notes](docs/release-notes.md).

## Packages

Install individual distributions to use only the components you need; their required dependencies
are installed automatically. For example, `pip install hkdfguard-cache-awssecretsmanager` installs
the AWS Secrets Manager cache and its dependencies. Alternatively, `pip install hkdfguard` installs all
twenty-three distributions, including every cloud integration. The `hkdfguard` metapackage contains no code.

Each component distribution installs one subpackage of the `hkdfguard` namespace package.

| Distribution                          | Import                                  | .NET assembly                        | Contents |
|---------------------------------------|-----------------------------------------|--------------------------------------|----------|
| `hkdfguard-diagnostics`               | `hkdfguard.diagnostics`                 | HkdfGuard.Diagnostics                | `HkdfGuardTelemetry`, `CacheMetrics`, span/attribute/event/metric names, `HkdfGuardLog` |
| `hkdfguard-abstractions`              | `hkdfguard.abstractions`                | HkdfGuard.Abstractions               | `CryptoProvider`, `CryptoProviderFactory`, `AeadAlgorithm`, `EphemeralKeyStorage`, `AeadValue`, `KeyRing`, `DataProtector`, `PipelineDataProtector`, `SecretPipelineWriter`, ... ; `BinaryDestination`/`AsyncBinaryDestination`, the process stdin a pipeline writes to; `ProtectedCacheBase`, `ServiceNames`, `ProtectedConfigurationPurpose`, the exception types; `JsonReader`, the strict JSON reader secrets are parsed with |
| `hkdfguard-cryptoprovider-managed`  | `hkdfguard.cryptoprovider.managed`    | HkdfGuard.CryptoProvider.Managed   | `InMemoryCryptoProvider`, `ManagedCryptoProviderFactory` (managed ephemeral keys, AES-256-GCM or ChaCha20-Poly1305), `PipelineDataProtector` (the pipeline's, AES-256-GCM or ChaCha20-Poly1305) |
| `hkdfguard-cryptoprovider-pipelineagent` | `hkdfguard.cryptoprovider.pipelineagent` | (Python and Go only) | `PipelineAgent`: a pipeline's secrets encrypted by the native `hkdfguard-pipeline` agent, so the DEK never enters Python. Linux only |
| `hkdfguard-native-interop`            | `hkdfguard.native.interop`              | HkdfGuard.Native.Interop             | `HkdfGuardNative` (the native library's functions and constants) and `NativeCapabilities`, the verified loaders of the native library, `NativeStatus` and `describe_status`, `NativeProcessHardening`, `NativeSessionMemory` (Windows: room for the library's locked session memory) |
| `hkdfguard-native`                    | `hkdfguard.native`                      | HkdfGuard.Native                     | `NativeCryptoProviderFactory`, `NativeCryptoProvider`: key files and native ephemeral keys held in the native library's protected memory; `NativeSecretSource`: certificate passwords protected by `hkdfguard protect` (Linux) |
| `hkdfguard-securefile`                | `hkdfguard.securefile`                  | HkdfGuard.SecureFile                 | `TrustedFile`, `KeyFileTrust`, `FileTooLargeError`: the native library's file location checks, in Python, for secrets files, certificates and any other file of a bounded size |
| `hkdfguard-integration-hashicorpvault` | `hkdfguard.integration.hashicorpvault` | HkdfGuard.Integration.HashiCorpVault | The Vault client library, and what every Vault integration shares: `VaultTlsOptions` (PEM or PKCS#12 trust and client keys, store passwords protected by the key ring), the token sources, the address, path and token checks, the retries, and `VaultRequestError` |
| `hkdfguard-dataencryptionkey`         | `hkdfguard.dataencryptionkey`           | HkdfGuard.DataEncryptionKey          | `KeyRing`, `KeyRingBuilder`, `DataEncryptionKey`, `DefaultFormatProvider` |
| `hkdfguard-cache`                     | `hkdfguard.cache`                       | HkdfGuard.Cache                      | `ProtectedCache`, `ProtectedCacheCollection`; `FilePerSecretCache` over a trusted folder of one already encrypted file per secret; `RemoteSecretCache`, `SecretValueSink`, `SecretJsonBody` (and the `SecretValueReceiver` it hands values to) for caches - and pipeline writers - over a secret store |
| `hkdfguard-cache-jsonsecretsfile`     | `hkdfguard.cache.jsonsecretsfile`       | HkdfGuard.Cache.JsonSecretsFile      | `JsonSecretsFileReadOnlyCache` over one trusted JSON file holding every secret already encrypted, as `SecretPipelineWriter.write_json_secrets` writes it: the whole file loaded and every value authenticated under its name on the first lookup, any failure refusing the whole file |
| `hkdfguard-cache-awssecretsmanager`   | `hkdfguard.cache.awssecretsmanager`     | HkdfGuard.Cache.AwsSecretsManager    | `AwsSecretsManagerSecretCache` over AWS Secrets Manager, through a botocore client |
| `hkdfguard-cache-azurekeyvault`       | `hkdfguard.cache.azurekeyvault`         | HkdfGuard.Cache.AzureKeyVault        | `AzureKeyVaultSecretCache` over Azure Key Vault secrets |
| `hkdfguard-cache-googlesecretmanager` | `hkdfguard.cache.googlesecretmanager`   | HkdfGuard.Cache.GoogleSecretManager  | `GoogleSecretManagerSecretCache` over Google Cloud Secret Manager, through a gRPC Secret Manager client |
| `hkdfguard-cache-hashicorpvault`      | `hkdfguard.cache.hashicorpvault`        | HkdfGuard.Cache.HashiCorpVault       | `HashiCorpVaultSecretCache` over HashiCorp Vault's KV secrets engine, through the standard library's HTTP client |
| `hkdfguard-pipeline`                  | `hkdfguard.pipeline`                    | HkdfGuard.Pipeline                   | `SecretPipelineWriter`, the shared base of the store writers: takes a fixed list of names (`name` or `name#key`) and a `PipelineDataProtector`, reads each secret once however many of its keys are listed, encrypts every value at once bound to its file name (`/` and `#` become `__`), keeps only the ciphertext, and writes one file per secret, the layout `FilePerSecretCache` reads, or one JSON file of them all, the file `JsonSecretsFileReadOnlyCache` reads - each also to a process's stdin, as a PAX tar archive of the files or as the JSON; no key ring |
| `hkdfguard-pipeline-awssecretsmanager` | `hkdfguard.pipeline.awssecretsmanager` | HkdfGuard.Pipeline.AwsSecretsManager | `AwsSecretsManagerSecretPipelineWriter` over AWS Secrets Manager, through a botocore client of its own or yours; a `SecretBinary` is refused |
| `hkdfguard-pipeline-azurekeyvault`    | `hkdfguard.pipeline.azurekeyvault`      | HkdfGuard.Pipeline.AzureKeyVault     | `AzureKeyVaultSecretPipelineWriter` over one Azure Key Vault, through a `SecretClient` of its own |
| `hkdfguard-pipeline-googlesecretmanager` | `hkdfguard.pipeline.googlesecretmanager` | HkdfGuard.Pipeline.GoogleSecretManager | `GoogleSecretManagerSecretPipelineWriter` over one Google Cloud project's Secret Manager, through a gRPC client's channel; each payload checked against its CRC32C and the secret it names |
| `hkdfguard-pipeline-hashicorpvault`   | `hkdfguard.pipeline.hashicorpvault`     | HkdfGuard.Pipeline.HashiCorpVault    | `HashiCorpVaultSecretPipelineWriter` and `HashiCorpVaultPipelineOptions` over a HashiCorp Vault KV engine, version 1 or 2, with the token from a `VaultTokenSource`, through the standard library's HTTP client |
| `hkdfguard-options`                   | `hkdfguard.options`                     | HkdfGuard.Options                    | `HkdfGuardOptions`, `KeyFileOptions`, `OptionsValidationError` |
| `hkdfguard-options-certificate`       | `hkdfguard.options.certificate`         | HkdfGuard.Options.Certificate        | `CertificateOptions` (one of a Windows store, a macOS keychain, a Linux OpenSSL provider, or a password-protected PKCS#12 or PEM file, with .NET's configuration keys), `CertificateOptionsValidator`, `CertificateOptionsLoader` and the `LoadedCertificate` it opens: a store's key is never exported - `sign`/`decrypt` call CNG or the keychain - and File and Linux sources give an `ssl.SSLContext`. Every certificate and key file is read through `TrustedFile` with the loader's `file_trust` (administrators only by default) |
| `hkdfguard-integration-configurationresolver` | `hkdfguard.integration.configurationresolver` | HkdfGuard.Integration.ConfigurationResolver | `ProtectedCacheValueProvider` and `ResolvingProtectedCacheCollection`, which resolve `${name}` templates from the caches; and the parts of ConfigurationResolver they use: `DefaultToken`, `ConfigurationItemReader`, `ConfigurationItemResolver`, `ConfigurationResolverBuilder`, `ValueProviderBase`, `CompositeValueProvider`, `ConfigurationKeyError` |

Naming: abstract base classes drop the .NET `I` prefix (`ICryptoProvider` -> `CryptoProvider`), and
concrete classes keep their descriptive .NET names (`InMemoryCryptoProvider`). Where an implementation
shares its ABC's name (`KeyRing`, `DataEncryptionKey`, `ProtectedCache`), the package tells them
apart: `hkdfguard.abstractions.KeyRing` is the ABC, `hkdfguard.dataencryptionkey.KeyRing` the
implementation. Methods and properties are snake_case.

## Example

```python
from hkdfguard.abstractions import ProtectedConfigurationPurpose
from hkdfguard.cryptoprovider.managed import ManagedCryptoProviderFactory
from hkdfguard.dataencryptionkey import KeyRingBuilder

with (KeyRingBuilder()
        .with_crypto_provider_factory(ManagedCryptoProviderFactory())
        .with_ephemeral_key(100)
        .build()) as ring:
    protector = ring.create_protector(ProtectedConfigurationPurpose.for_key("ConnectionStrings:Admin"))
    result = bytearray(protector.get_max_decrypted_length(encrypted))
    length = protector.decrypt(encrypted, result)
    ...  # use result[:length], then zero it
```

Every key has one algorithm: the ring's default (`with_algorithm`, AES-256-GCM unless set) or the
one given to `with_key_file` or `with_ephemeral_key`. `ManagedCryptoProviderFactory` makes managed
ephemeral keys only, and refuses a key file or a native ephemeral key with `PlatformNotSupportedError`.

On a host with the native library (0.9.4 or later), `hkdfguard-native`'s `NativeCryptoProviderFactory`
opens key files and native ephemeral keys in the library's protected memory, and makes managed
ephemeral keys too:

```python
from hkdfguard.abstractions import AeadAlgorithm, EphemeralKeyStorage
from hkdfguard.dataencryptionkey import KeyRingBuilder
from hkdfguard.native import NativeCryptoProviderFactory

with (KeyRingBuilder()
        .with_service_name("com.example.orders")
        .with_crypto_provider_factory(NativeCryptoProviderFactory())
        .with_key_file(3, "/etc/hkdfguard/keys/com.example.orders/v3.key", AeadAlgorithm.CHACHA20_POLY1305)
        .with_ephemeral_key_storage(EphemeralKeyStorage.NATIVE)
        .with_ephemeral_key(100)
        .build()) as ring:
    ...
```

Python never reads a key file: it hands the native library the path, and the library opens it,
checks its owner, permissions and location (beneath one of its policy's key file roots), and
unwraps it under the service's KEK. Each key is opened with a probe that runs every one of those
checks, so a bad key fails `build`, not the first encrypt. A native ephemeral key's DEK is generated
and wrapped by the library; the process keeps only the wrapped payload, and closing the ring ends
its native session.

On Windows, a process that holds more than two or three keys at once (key files and native
ephemeral keys together) must first make room for their locked memory, once, before building a
ring: `NativeSessionMemory.reserve(sessions)`. Without it the key past what fits fails `build`
with status -118. See [Locked session memory on Windows](#locked-session-memory-on-windows).

## Encryption budget

With random 96-bit nonces, AES-GCM and ChaCha20-Poly1305 are safe for about 2^32 encryptions under
one key (NIST SP 800-38D). Each managed key counts the encryptions under it, warns at 2^28, and
refuses to encrypt past 2^31 (`EncryptionBudget`). Decryption is never limited.

That count is kept per process, by design. It is exact for the key an application should encrypt
with at runtime: an ephemeral key, generated at startup and held only in that process (or, with
`EphemeralKeyStorage.NATIVE`, in the native library), so no other process or restart ever adds to
its use. Key files carry what the deployment pipeline encrypted and are meant to be decrypted at
runtime; how long a key file may encrypt is the native policy's to say (`encrypt_max_age_seconds`).

**For encrypt operations, add an ephemeral key** at a version above every key file
(`KeyRingBuilder.with_ephemeral_key(2)` beside `with_key_file(1, ...)`). New values are then encrypted under it, while the pipeline's values still decrypt
under their key files. A value encrypted under an ephemeral key can't be decrypted once the process
exits, which suits caches and other in-process data; never persist it.

When the current ephemeral key reaches its limit, the encrypt that hit it raises
`EncryptionLimitReachedError` (a `CryptographicError`), and the ring starts one early rotation on a
worker thread - at most once a minute, and also when scheduled rotation is off - so later encrypts
use a fresh key (`HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_STARTED`, event 14). Values under the
superseded key still decrypt until its retention ends. The caches never lose a value to that:
`ProtectedCache` re-encrypts its values under the new key when the ring rotates, and a remote
secret cache or `ResolvingProtectedCacheCollection` fetches or resolves a value again once its key
has retired.

## Configuration

`hkdfguard-options` lets a configuration file describe the ring. `HkdfGuardOptions.from_mapping`
reads a parsed section (JSON, TOML, YAML), matching keys ignoring case and underscores, so a .NET
`appsettings.json` `HkdfGuard` section reads unchanged. `require_valid()` reports every problem at
once, and `apply_to` copies the settings onto a builder:

```python
import tomllib
from hkdfguard.options import HkdfGuardOptions

with open("/etc/myapp/config.toml", "rb") as file:
    options = HkdfGuardOptions.from_mapping(tomllib.load(file)["hkdfguard"]).require_valid()

with (options.apply_to(KeyRingBuilder())
        .with_crypto_provider_factory(ManagedCryptoProviderFactory())
        .build()) as ring:
    ...
```

```toml
[hkdfguard]
service_name = "com.example.orders"
algorithm = "Aes256Gcm"              # optional: or "ChaCha20Poly1305"
ephemeral_key_storage = "Managed"    # optional: or "Native"
ephemeral_keys = [100]
```

Unlike .NET's binder, an unknown key is an error rather than ignored, so a misspelt setting can't
silently fall back to a default. A `key_files` path must be fully qualified (from `/`, or a drive and
root on Windows): a relative one would name a different file in each working directory the service
is started from.

## Differences from .NET, by design

- **Synchronous API, except cache reads and pipeline pulls and stream writes.** Every .NET
  `...Async` method is a blocking call (`build()`, `open_key_file(...)`, `create_ephemeral(...)`); there is no
  `CancellationToken`. Ephemeral key rotation, scheduled and early, runs on daemon threads. The
  exceptions are the read surface of a cache: `ProtectedReadOnlyCache` has `decrypt_async` and
  `find_max_decrypted_length_async` coroutines (asyncio), which a cache over a secret store uses so a
  miss doesn't block the event loop; a secret pipeline writer's pull, which is both `pull_secrets()`
  (blocking) and `pull_secrets_async()` (.NET's `PullSecretsAsync`); and what a pipeline writes to a
  process's standard input, where .NET's `Stream` is either a binary file-like object written and
  flushed (`BinaryDestination`: `Popen.stdin`, a file; `write_dek`,
  `write_protected_secret_files_to_stream`, `write_json_secrets_to_stream`) or an asyncio stream
  written and drained (`AsyncBinaryDestination`: `asyncio.create_subprocess_exec(...).stdin`;
  `write_dek_async`, `write_protected_secret_files_async`, `write_json_secrets_async`, .NET's
  `WriteDekAsync`, `WriteProtectedSecretFilesAsync` and `WriteJsonSecretsAsync`). Cancelling the
  awaiting task takes the place of the `CancellationToken`.
- **Disposal** is `close()`, and every disposable type is a context manager. `KeyRing.close()`
  never waits for a rotation blocked in the native library: a key that rotation creates after the ring closed
  is closed instead of added.
- **Buffers.** Secrets travel in writable buffers (`bytearray` or `memoryview`) so they can be
  zeroed; immutable `bytes` are refused wherever a plaintext would need zeroing. A key writes its
  value into the caller's buffer (`encrypt_into`, sized by `get_value_buffer_length`) and decrypts into
  one, with the AEAD's scratch buffers zeroed after each call. The plaintext and result buffers of an encrypt must not overlap: it is refused
  with `ValueError`, since encrypting in place would destroy the plaintext. Decrypt writes UTF-8 bytes into the caller's buffer and returns the count; as in
  every other port, nothing decrypts to an immutable `str`, so decode only what you must. AAD is the keyword-only argument `aad=`. A `str`
  plaintext is encoded into a `bytearray` that is zeroed, but the `str` itself and the temporary
  `bytes` CPython builds while encoding it can't be: hold a secret in a buffer from the start if
  it must not linger.
- **`TryGet...(out ...)`** becomes `find...` returning a value or `None`.
- **Exceptions:**
  - `ArgumentException` -> `ValueError`, and `ArgumentNullException` -> `TypeError`.
  - `ObjectDisposedException` -> `ObjectClosedError` (a `RuntimeError`), and
    `InvalidOperationException` -> `RuntimeError`.
  - `KeyNotFoundException` -> `KeyNotFoundError` (a `LookupError`).
  - `FormatException` -> `EncryptedFormatError` (a `ValueError`).
  - A refused native library is a `PermissionError`, and a missing one is a
    `NativeLibraryNotFoundError` (an `OSError`).
  - Reading a file with `TrustedFile` (`hkdfguard-securefile`): `FileNotFoundException` ->
    `FileNotFoundError`, `UnauthorizedAccessException` -> `PermissionError`, and
    `InvalidDataException` -> `FileTooLargeError` (an `OSError`) when a file is longer than its
    caller allows. A `KeyFileTrust` naming a principal that can't be trusted is a `ValueError`
    (.NET's `ArgumentException`).
  - `PlatformNotSupportedException` -> `PlatformNotSupportedError` (a `RuntimeError`), as
    `ManagedCryptoProviderFactory` reports a key file or a native ephemeral key; a platform with no
    native library at all is a `NotImplementedError`.
  - A key file the native library refuses as it opens it: `FileNotFoundError`; `PermissionError`
    (.NET's `UnauthorizedAccessException`) when it is unreadable, untrusted or outside the key file
    roots; `InvalidKeyFileError` (an `OSError`; .NET's `InvalidDataException`) when it holds no valid
    wrapped key. Opening one key file under both algorithms in one process is a `RuntimeError`
    (.NET's `InvalidOperationException`).
  - `CryptographicException` and `AuthenticationTagMismatchException` become `CryptographicError`
    and `AuthenticationTagMismatchError`.
- **Memory hygiene:** CPython has no pinned or stack allocation, so zeroing erases the live copy of
  a secret but not copies the allocator may have left; `str` values can never be zeroed, and
  encoding a `str` always passes through a temporary immutable `bytes`. `cryptography`'s AEAD
  objects also keep their own copy of a managed key for as long as the session exists, and zeroing
  this library's key buffer doesn't reach that copy; the session releases the cipher when the key
  is closed, and whether the copy is wiped then is up to `cryptography`. Process hardening, which
  blocks core dumps and debugger attachment, is what keeps such copies out of reach.
- **Logging:** a `None` logger means the package's own logger (e.g. `hkdfguard.cache`). The event id
  and name travel as the record attributes `event.id`, a plain `int`, and `event.name`, the same names as
  the other ports' (read one with `getattr(record, "event.id")`); compare the id with the members of
  `hkdfguard.diagnostics.HkdfGuardEventId` (for example `HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_FAILED`) to
  filter on one entry. .NET's Critical is `logging.CRITICAL`.
- **Telemetry** goes to OpenTelemetry's global providers, or to those given to
  `HkdfGuardTelemetry.set_tracer_provider` / `set_meter_provider`. The counter
  `hkdfguard.cache.operations` counts cache adds, decrypts and fetches by operation and result.

## Native access

`hkdfguard-native-interop` calls the native library through `ctypes`. The library is installed
separately and loaded only from its verified location, exactly as in .NET and Java: path ACLs,
Authenticode signer, root and EKU, and PE checks on Windows, then that the module Windows mapped is
the verified file, with dependencies found only in System32; ownership, code signature, dyld
environment and dependency checks on macOS, where every dependency must be in dyld's shared cache;
root ownership, dynamic-linker environment and dependency checks on Linux, where
the library is not content-pinned and a release's authenticity is verified with Sigstore/cosign when
the package is installed.

| Platform | Library                                                                 | Command-line tool                              |
|----------|-------------------------------------------------------------------------|------------------------------------------------|
| Windows  | `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`                             | `%ProgramFiles%\HkdfGuard\v1\hkdfguard.exe`    |
| Linux    | `/usr/lib/<multiarch>/libhkdfguard.so.1`, or `/usr/lib64/libhkdfguard.so.1`, from the `libhkdfguard1` package (`hkdfguard-libs` on RPM distributions); x64 and arm64 | `/usr/bin/hkdfguard` |
| macOS    | `/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib`, or `~/.hkdfguard/v1/libhkdfguard.dylib` | `hkdfguard` |

On **macOS** the per-user location is used only when there is no system install. Its home folder
comes from the account database (`pwd.getpwuid`), never `$HOME`, so setting the environment can't
move it. The user's own account can write to it, so it is refused unless the application calls
`hkdfguard.native.interop.allow_mac_user_install()` before anything loads the library: meant for
development, never a server. Called after a load that didn't allow it, it raises an error. There is
no environment variable for it. Either install must be version 0.9.4 or later - the library's `LC_ID_DYLIB` current
version, which its signature covers - so an older signed release can't be planted in its place.
No folder above it, nor the file, may carry an extended ACL entry letting anyone else write to it
(`chmod +a`, which the mode bits don't show); only the install's owners may hold one, never a group.
Nor may a group write to any of them, but for `wheel` or `admin` on `/`, `/Library`,
`/Library/Application Support` and `/Users` when the folder is sticky; if one is refused, run
`sudo chmod g-w` on it.
The library and its install folders must also be unchanged from those checks to the moment it is
loaded, or it is unloaded and refused; a per-user install is still only as safe as the user's own
account, which can write to it.
On **Windows** the same 0.9.4 floor applies to `HkdfGuard.dll`'s signed version resource, and a DLL
with none is refused.

Certificate revocation: on Windows, once the signature and its pins have passed, the loader asks
WinVerifyTrust once more, now checking revocation across the signing chain and allowed to fetch
revocation data over the network. It refuses the library only when a certificate is definitely
revoked; if revocation can't be determined (offline, no data), it loads. A host whose network
silently drops traffic, rather than refusing it, may stall once, on the first load, until that
lookup times out. On macOS the loader does the same: after the signature check, it runs
`SecStaticCodeCheckValidity` again with `kSecCSEnforceRevocationChecks`, and refuses the library only
when macOS reports its signing certificate or its notarization revoked; anything else (offline,
say) lets it load. The Developer ID and Team ID pins, the admin-only system install and the minimum
library version still apply, and a compromised signing identity is also answered by a new release
and a raised minimum version.

On **Linux**, `LinuxNativeLibraryLoader` uses the package's file in the Debian multiarch directory
(`/usr/lib/x86_64-linux-gnu` or `/usr/lib/aarch64-linux-gnu`, by the interpreter's architecture) if
it is there, otherwise the one in `/usr/lib64`. Only "nothing is there" moves on; a location that
can't be examined is refused. It is loaded with `ctypes.CDLL` of that absolute path, never of a bare
name. Before loading, it requires all of the following:
- Every directory on the path, every symbolic link followed, and the file itself are owned by root,
  and no directory or file is writable by its group or by others. Links are followed one component
  at a time and each target is checked where it lies, so `/lib -> usr/lib` passes and a link into a
  user's directory does not.
- The dynamic linker's environment is checked. `dlopen` of an absolute path is
  never searched for, but the library's dependencies are found by name - and `libtss2-esys`
  receives every ECDH shared secret. So every `LD_LIBRARY_PATH` directory, and every path-named
  `LD_PRELOAD` or `LD_AUDIT` object, must pass the same path checks, and none may be relative,
  empty (the working directory) or use `$ORIGIN`-style tokens. Both the environment the process
  started with (`/proc/self/environ`) and the current one (`os.environ`) are checked. A value of
  one of these variables that isn't UTF-8 is refused: the dynamic linker reads its bytes, and no
  other variable is decoded.
  This check catches a misconfigured environment. It can't stop someone who controls the
  service's environment: whatever `LD_PRELOAD` or `LD_AUDIT` loads runs when the process starts,
  before the check, and can hide from it. Protect the service's environment (its unit file,
  container spec or launch configuration) as carefully as its binaries.
- The library must be version 0.9.4 or later. From 0.9.5 on it states its version in an ELF note, which
  the loader reads from the file, however it was installed: by a package, from the container overlay
  image or from the tarball. 0.9.4 has no note, so its installed package's version is used:
  `libhkdfguard1` in `dpkg`'s status file, or else the package that owns the file, as `rpm` reports it. A
  library with neither is refused, and so is one without a note whose package is recorded as 0.9.5 or
  later, since it can't be that package's file.
- Every folder on the Python executable's `DT_RPATH`, which the linker searches for the library's
  dependencies when the executable has no `DT_RUNPATH`, must pass the same path checks, with
  `$ORIGIN` taken as the executable's folder. python-build-standalone's Python, which uv installs,
  has one (`$ORIGIN/../lib`), so install it as root where only root can write
  (`UV_PYTHON_INSTALL_DIR=/opt/python`), or use the distribution's Python.

On macOS the loader refuses, before any check loads a framework, while any `DYLD_*` variable but
the `DYLD_PRINT_*` diagnostics is set - `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`,
`DYLD_FRAMEWORK_PATH`, the `DYLD_FALLBACK_*` and `DYLD_VERSIONED_*` paths, `DYLD_IMAGE_SUFFIX` and
any other: each makes dyld inject code or find a library the native library calls with every DEK
somewhere else. The same limit applies - dyld acts on them at process start - and the real protection
is a host signed with the Hardened Runtime, which makes dyld ignore them. Every image the library
names in its load commands must be an absolute path in dyld's shared cache, so none is read from the
file system or searched for; a fat library with more than one arm64 slice is refused, so the version
and dependencies checked are those of the slice dyld maps. After `dlopen`, the header and load
commands dyld mapped must say what the file's did, and each dependency must be loaded under its own
name; otherwise the library is unloaded and refused.

On Linux, before loading, the process's own dynamic linker is asked in list mode (`ld.so --list`,
what `ldd` uses) where it would find every library `libhkdfguard.so.1` pulls in, under the
`LD_LIBRARY_PATH` and `LD_PRELOAD` the process started with; each must pass the same path checks,
so a dependency found somewhere writable is refused before any of its code runs. (This is the
package's only child process: the verified linker, run without a shell, in an environment holding
just those two variables.) After loading, `dladdr` must place the library's export in the verified
file, and every object in its dependency closure, read from each file's `DT_NEEDED` entries, must
be bound to a file that passes the path checks. That catches a dependency the process had already
loaded from somewhere else under the same name; the library is then unloaded and the load refused. Any failed check
raises `PermissionError`; a library that isn't installed raises `NativeLibraryNotFoundError`, and an
interpreter that is neither x64 nor arm64 an `OSError` with errno `ENOTSUP`. There is no fallback
and no override. Two things are outside the loader's reach: the TPM transport module tpm2-tss loads
at the first TPM call, which only the environment check covers, and Python's own injection points
(`PYTHONPATH`, `sitecustomize`, `.pth` files), which need a protected service environment on every
platform.

**Status codes** are shared, number for number, by the Windows, Linux and macOS libraries (the
`HKDFGUARD_ERR_*` table in each platform's `hkdfguard.h`), so they are defined once, as
`NativeStatus`, with one shared description each (`describe_status`); a platform adds only what to do
about a code there (the `HkdfGuardUsers` group and HKLM policy on Windows,
`/etc/hkdfguard/policy.toml` on Linux, the keychain and Secure Enclave on macOS). A failed call
names the status and its meaning, e.g. `status -17 (no KEK is provisioned for this service; run
hkdfguard provision)`.

| Codes      | Meaning                                                                                       |
|------------|-----------------------------------------------------------------------------------------------|
| 0          | OK                                                                                            |
| -1 .. -6   | invalid argument, buffer too small, provider unavailable, provider error, crypto error, internal error |
| -8, -9     | invalid service name, invalid machine policy                                                  |
| -10 .. -12 | wrapped payload malformed, failed authentication, unsupported version                         |
| -13        | wrapped payload version this host's policy doesn't use (Windows: `ClassicalMode`)            |
| -16 .. -20 | KEK fingerprint mismatch, KEK not found, KEK access denied, KEK invalid, process hardening failed |
| -32 .. -39 | file not found, access denied, I/O, too short, too long, plaintext key, malformed, untrusted |
| -40        | file outside the folders the native policy allows key files in                                |
| -64        | Windows: an invalid `KeyUseGroups` or `DeployerGroups` policy entry                           |
| -80        | Linux: an invalid deployer group                                                              |
| -96 .. -100 | macOS: access control creation, key generation, keychain write, KEK verification, keychain read failed |
| -112 .. -120 | session suspended, session limit, encryption limit, algorithm unsupported, value malformed, value failed authentication, memory protection failed, key rotation required, payload expired |
| -128 .. -138 | envelope delivery reasons of the command-line tool; no function returns them              |

Every other code (-7, -14 .. -15, -21 .. -31, -41 .. -63, ...) is reserved. `NativeStatus.NOT_SUPPORTED`
is this port's own: the loaded library lacks the functions a call needs.

**Key files are read only by the native library.** `KeyRingBuilder.build` makes each key file's
path absolute and hands it to the crypto provider factory; Python never opens, stats or reads a key
file. The native library refuses a missing (-32) or unreadable (-33) file, anything but a regular
file (-34), a file of the wrong size (-35, -36), one holding what looks like an unwrapped key (-37,
treat it as a key exposure), a right-size file that isn't a valid wrapped payload (-38), an
untrusted path (-39), and a file outside the folders its policy allows key files in (-40). These
checks can't be turned off.

### Locked session memory on Windows

The Windows library locks every open key's memory into RAM with `VirtualLock`, so it is never
written to the page file: **28 KiB per session** (each key file, and each native ephemeral key),
plus **4 KiB once per process**. Windows limits what a process may lock by its minimum working set,
which starts at 200 KiB: about six sessions in a process that locks nothing else, fewer than the
default `SessionMaxSessions` of 8. The library never raises it itself; the application does. If it
doesn't, the session past what fits is refused with `MEMORY_PROTECTION_FAILED` (-118), which
`KeyRingBuilder.build` raises as a `CryptographicError`. It depends on how many keys are open, so a
process can run for weeks and then fail when a key rotation adds one.

`NativeSessionMemory.reserve` raises the working set by what a number of sessions lock. Call it
once, early in startup, before the first key ring is built:

```python
from hkdfguard.native.interop import NativeSessionMemory

NativeSessionMemory.reserve(8 + 2)   # SessionMaxSessions, plus the native ephemeral keys held at once
```

Count every session the process holds at once:

- each key file, once per identity that uses it, up to the policy's `SessionMaxSessions` (8 by
  default, at most 64). Rings over the same key file share its session, and the session outlives
  the ring until it has gone unused for `SessionIdleSeconds` (15 minutes by default), so count a
  key file a ring used recently as well as one in use.
- each native ephemeral key held (`EphemeralKeyStorage.NATIVE`), up to `SessionMaxWrappedSessions`
  (16 by default, at most 256). Its session ends when its ring closes. Managed ephemeral keys lock
  nothing.

Sizing for the policy's limits (`8 + 16` by default) covers anything the library will open. Add
room for anything else the process locks. Each call adds to what earlier calls reserved, so call it
once. A process that holds no more than two or three keys at once doesn't need it.

It raises the maximum working set and then the minimum, keeping both limits soft, as they are by
default: Windows doesn't hold the process to them, and only locked pages are guaranteed to stay in
RAM. It needs the "Increase a process working set" right (`SeIncreaseWorkingSetPrivilege`), which
Windows grants to Users by default; if Windows refuses, it raises `OSError` and changes nothing.
`NativeSessionMemory.bytes_for(sessions)` gives the number of bytes it adds.

On Linux and macOS it does nothing, so cross-platform code can call it unconditionally. There the
library locks with `mlock`, bounded by `RLIMIT_MEMLOCK`, which the service's configuration sets
(`LimitMEMLOCK=` in a systemd unit), not the process.

Don't set the policy's `SessionRequireLockedMemory` to 0 to avoid this: sessions then open with keys
that can be paged out to disk.

### Process hardening

Plaintext, secrets and managed DEKs pass through your process's memory, so a crash dump, or
another process of the same user attaching a debugger or reading that memory, could recover them. `NativeProcessHardening.apply()`
calls the native library's `hkdfguard_harden_process_with_flags` to close that off, on every
platform:

| Platform | What it does |
|---|---|
| Windows | Crash reports leave out the heap, and the process's and its threads' access lists are replaced so only SYSTEM can read or write its memory, inject threads or duplicate its handles. Its own account keeps only query, synchronize and terminate. |
| Linux | Core dumps off (hard limit included), and the process marked non-dumpable, which also stops ptrace and `/proc/<pid>/mem` access by the same user. |
| macOS | Core dumps off and debugger attachment denied. Whether code can be injected depends on the host executable's code signature, which the library checks but can't change. |

Neither the native library nor any machine policy does this for you: it changes process-wide
state your application owns, so it is opt-in. Call it once, early in startup - before starting
worker threads on Windows, and after any privilege drop on Linux:

```python
from hkdfguard.native.interop import NativeProcessHardening

NativeProcessHardening.apply()   # raises RuntimeError if it fails: don't start
```

Debuggers, `py-spy` and crash dumps stop working for the process. It is a same-user barrier: it
does not stop administrators, root, SYSTEM, `SeDebugPrivilege`, `CAP_SYS_PTRACE` or the kernel, and
it does not keep memory out of swap, the page file or hibernation files. An option the library
doesn't define raises `ValueError` before the native call.

`NativeProcessHardening.apply(ProcessHardeningOptions.REQUIRE_PROTECTED_SIGNATURE)` is the strict
form the native command-line tools use: it fails unless no other process of the same user can
debug or inject into this one.

- **Windows:** it also closes threads started later, and everything else the process creates
  afterwards without its own security descriptor (child processes, named pipes, named events), to
  its own account. Use it in a service that shares no objects with other processes by name.
- **macOS:** it fails unless the host executable is signed with the Hardened Runtime and without
  the `get-task-allow` or `DYLD_*` entitlements, so unsigned hosts - a python.org, Homebrew or
  virtual-environment `python` - can't use it. Without it, a weak signature is only logged.
- **Linux:** it adds nothing; the plain call already guarantees it.

**Python on Windows:** the plain call closes the threads that exist when it runs, and threads
started later keep the default access, which lets other processes of the same user read and change
their registers. CPython starts no threads of its own, so calling it first thing covers the
process, until something starts one: `threading`, `concurrent.futures`, asyncio's default executor
(`run_in_executor`, `asyncio.to_thread`), or a library's background thread (a metrics exporter, a
gRPC or database driver). A long-running program almost always does, so **use
`REQUIRE_PROTECTED_SIGNATURE` for a Windows service**: it closes later threads too.

## Reading secrets from a folder, one file per secret

`FilePerSecretCache` (`hkdfguard-cache`) is a `ProtectedReadOnlyCache` over a local folder holding
one file per secret: the file named `Db-Password` holds that secret's value, already encrypted and
formatted (`enc::v3::...`). Nothing is read up front: the first lookup of a name reads that one
file, checks its value authenticates, and caches it in memory still encrypted, exactly as the file
holds it. Every later lookup is served from memory:

```python
from hkdfguard.cache import FilePerSecretCache
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.securefile import KeyFileTrust

deployers = KeyFileTrust(windows_principals=["S-1-5-21-...-1005"], unix_user_ids=[1001])  # the account that deploys secrets
secrets = FilePerSecretCache(r"C:\HkdfGuardSecrets\myapp", deployers, key_ring, DefaultFormatProvider())

result = bytearray(secrets.find_max_decrypted_length("Db-Password") or 0)
written = secrets.decrypt("Db-Password", result)  # 0 if there's no such file; or: await secrets.decrypt_async(...)
```

Each file must be encrypted for its own name, with the purpose
`ProtectedConfigurationPurpose.for_key(name)`. That is what `PipelineDataProtector.encrypt(value,
name)` writes for the secret identifier `name` (a `SecretPipelineWriter` from `hkdfguard-pipeline` writes such a folder from a secret store), and what
`key_ring.create_protector(ProtectedConfigurationPurpose.for_key(name)).encrypt(value)` writes. A file
copied under another name fails with an `AuthenticationTagMismatchError` when it is loaded, and isn't
cached, so a corrected file is read on the next lookup.

Every file is read through `TrustedFile` (`hkdfguard-securefile`), so it is refused, with a
`PermissionError`, unless it and every folder above it are owned and modifiable only by the operating
system's administrators and the principals the `KeyFileTrust` adds. Add the account that deploys
secrets, never the one the application runs as: one that can rewrite its own secrets can be made to
roll one back.

A name is a file name: 1-255 ASCII letters, digits, `-`, `_` and `.`, neither starting nor ending with `.`, and not a Windows device name such as `CON` or `com1.txt`, so it
can't reach outside the folder. Any other name (for example `ConnectionStrings:Admin`), a missing or
empty file and a missing folder all return 0, so the cache can sit in a `ProtectedCacheCollection`
beside other sources - ahead of any remote one. A missing secret isn't remembered, but the folder's
listing is kept for up to 5 seconds, so a file added under a name in another case can take that long to be found. Names match ignoring ASCII case on every platform, as values are bound:
`DB-PASSWORD` finds the file `db-password`, on Linux too. The two authenticate as each other, so while the folder
holds two files whose names differ only in case, as Linux allows, either name raises
`PermissionError` rather than risk serving one secret as the other. A file over 64 KiB raises `FileTooLargeError` (an
`OSError`); any other read failure raises the `OSError`, and a file that isn't a formatted value
`EncryptedFormatError`. `decrypt` reads a file on the calling thread; `decrypt_async` reads it in a
worker thread, so the event loop isn't blocked. A cached value isn't refreshed: a changed file is
picked up by a new cache instance.

`JsonSecretsFileReadOnlyCache` (`hkdfguard-cache-jsonsecretsfile`) reads the same secrets from one
JSON file instead - a single object mapping each name to its encrypted value, as a pipeline's
`write_json_secrets` writes it. It takes the same `KeyFileTrust`, key ring and format provider, and
reads the file through `TrustedFile` on the first lookup: every value must authenticate under its
name, or the whole file is refused and read again next time. Names follow the folder's rule and are
matched ignoring ASCII case; a file that isn't exactly that object raises `InvalidSecretDataError`,
and one over 1 MiB (by default) `FileTooLargeError`. See its README.

## Opening a certificate from a store, a provider or a file

`hkdfguard-options-certificate` ports .NET's `HkdfGuard.Options.Certificate`: `CertificateOptions`
(read with `from_mapping` from the same `appsettings.json` section) names one certificate in the
Windows store, a macOS keychain, an OpenSSL 3 provider on Linux, or a PKCS#12 or PEM file whose
password is a secret in a `ProtectedReadOnlyCache` (on Linux, `hkdfguard-native`'s `NativeSecretSource`
over a file `hkdfguard protect` wrote); `CertificateOptionsLoader.load` validates it and
opens it, choosing among a store's certificates with the subject or thumbprint named the one valid now that
expires last:

```python
import ssl
from hkdfguard.options.certificate import CertificateOptions, CertificateOptionsLoader

with CertificateOptionsLoader(secrets).load(CertificateOptions.from_mapping(config["Certificate"])) as certificate:
    context = certificate.create_ssl_context(ssl.Purpose.CLIENT_AUTH)  # File and Linux sources
```

Every certificate and key file is read through `TrustedFile`, and refused unless only the operating
system's administrators, and the principals the loader's `file_trust` (a `KeyFileTrust`) adds, could
have written it and the folders above it. Add the account that deploys the files when it isn't an
administrator: `CertificateOptionsLoader(secrets, file_trust=deployers)`.

A Windows or macOS store's key stays in CNG or the keychain: `sign` and `decrypt` call the store,
and `create_ssl_context` refuses, since Python's `ssl` takes a key only from a file. A Linux provider's
key (a TSS2 key file, or a `pkcs11:` URI) is read by `ssl` through the provider's decoder, under a
Python linked to the system OpenSSL 3. A file's key is decrypted by the package's own PKCS#12 and PBES2
reader into buffers that are wiped, re-encrypted under a throwaway password, and handed to `ssl`
through a private temporary file; RC2/RC4 files are refused. The
[package README](packages/hkdfguard-options-certificate/README.md) lists the differences from .NET, and
[Open a certificate from a store, a provider or a file](docs/how-to/use-certificate-options.md) sets
up each source and its opt-in tests;
[Protect a certificate's password](docs/how-to/protect-a-certificate-password.md) keeps a file's
password with `hkdfguard protect` on Linux.

## Caching secrets from a secret store

The four `hkdfguard-cache-*` distributions are `ProtectedReadOnlyCache`s over a secret store. Each
one fetches a secret the first time it is looked up, encrypts it under the key ring's current key,
bound to its name, and from then on holds only the ciphertext. Nothing is listed or fetched up front.
A name is a secret's name, optionally followed by `#` and a key: `app-config#api-key` is the
`api-key` member of the JSON object the secret `app-config` holds, and `app-config` is the whole
value. One fetch caches the whole value and every key, and concurrent lookups of one secret, from
threads or event loops, share that fetch. A missing secret reads as 0 bytes,
and is remembered as missing for `miss_lifetime` (5 seconds by default, zero to turn it off, at most
1,024 names at once), so repeated lookups of it don't each call the store and a secret just created can
take that long to appear; a fetch that fails is never remembered.

The response body is taken out of the SDK's response before the SDK parses it, so the secret never
becomes a `str`; the SDK parses a copy with the value blanked out. What Python can't zero (the
immutable `bytes` the HTTP or gRPC stack read the body into) is described in each package's
README.

```python
import boto3
from hkdfguard.cache import ProtectedCacheCollection
from hkdfguard.cache.awssecretsmanager import AwsSecretsManagerSecretCache

client = boto3.client("secretsmanager")  # the application creates, configures and owns the client
secrets = AwsSecretsManagerSecretCache(client, key_ring)
caches = ProtectedCacheCollection().add(local_cache).add(secrets)

result = bytearray(caches.find_max_decrypted_length("prod/app-config#api-key") or 0)
written = caches.decrypt("prod/app-config#api-key", result)  # or: await caches.decrypt_async(...)
```

| Store | Distribution | How the body is captured |
|---|---|---|
| AWS Secrets Manager | `hkdfguard-cache-awssecretsmanager` | a botocore `before-parse` handler, active only for the cache's own calls |
| Azure Key Vault | `hkdfguard-cache-azurekeyvault` | a per-retry azure-core pipeline policy reading the body as a stream |
| Google Cloud Secret Manager | `hkdfguard-cache-googlesecretmanager` | the gRPC call made with the cache's own response deserializer, so no protobuf message holds the payload |
| HashiCorp Vault | `hkdfguard-cache-hashicorpvault` | the HTTP response streamed straight into the parser |

Each package's README covers its names, options and errors.

## Writing secrets from a store in a pipeline

The four `hkdfguard-pipeline-*` distributions are the other end of `FilePerSecretCache`: a
provisioning pipeline, running before a durable KEK exists, pulls a fixed list of secrets from a
secret store, encrypts each at once with a `PipelineDataProtector` - one DEK generated in memory,
used with one algorithm (`AeadAlgorithm.AES_256_GCM`, the default, or `CHACHA20_POLY1305`), no key
ring - and writes one encrypted file per secret. The protector's DEK is then piped to `hkdfguard wrap
--dek-stdin` on the host (or to `hkdfguard seal-dek --dek-stdin` in the pipeline, for signed
delivery), and the host registers the key file in its `key_files` at the protector's `key_version`
with the protector's `algorithm`, so `FilePerSecretCache` decrypts the files at runtime. The DEK
travels without its algorithm, so the pipeline emits that `key_files` entry alongside it. They never
depend on the runtime caches.

**The DEK exists in memory only, and is persisted only on the host.** No API accepts a DEK: each
protector generates its own, so every pipeline run makes a new one and deploys its values with its
key file, at a new key version or replacing a version's key file and every value under it. The DEK
leaves the process only through `write_dek`, `write_dek_async` or `get_key_as_base64`, to the
`hkdfguard` CLI - never to a secret store, a pipeline variable, an artifact, a cache or a log. These
hand over the DEK itself, never the ChaCha20-Poly1305 subkey `K_chacha`, which the host derives.

On a Linux runner the DEK can stay out of Python altogether. `hkdfguard-cryptoprovider-pipelineagent`'s
`PipelineAgent` goes where the protector does, and has the native `hkdfguard-pipeline` tool generate the
DEK in locked memory, encrypt each value and seal the DEK to the hosts. See
[Keep the DEK out of the pipeline's process](docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).

```python
import subprocess

from hkdfguard.abstractions import AeadAlgorithm
from hkdfguard.cryptoprovider.managed import PipelineDataProtector
from hkdfguard.dataencryptionkey import DefaultFormatProvider
from hkdfguard.pipeline.awssecretsmanager import AwsSecretsManagerSecretPipelineWriter

with (PipelineDataProtector(DefaultFormatProvider(), 3, AeadAlgorithm.CHACHA20_POLY1305) as protector,
      AwsSecretsManagerSecretPipelineWriter(protector, ["prod/app#username", "prod/app#password", "prod/api-key"]) as writer):
    writer.pull_secrets()                                    # or: await writer.pull_secrets_async()
    writer.write_protected_secret_files("/etc/myapp/secrets")  # prod__app__username, prod__app__password, prod__api-key
    # Then pipe the DEK to hkdfguard on standard input - here wrap, on the host - ...
    key_file = "/etc/hkdfguard/keys/com.company.orders/v3.key"  # beneath a [key_files] root of the host's policy
    with subprocess.Popen(["hkdfguard", "wrap", "-kf", key_file, "-sn", "com.company.orders", "--dek-stdin"],
                          stdin=subprocess.PIPE, bufsize=0) as wrap:
        protector.write_dek(wrap.stdin)
        wrap.stdin.close()
    if wrap.returncode != 0:  # the DEK only counts as delivered if hkdfguard says so
        raise RuntimeError(f"hkdfguard wrap failed with exit code {wrap.returncode}.")
    # ... and deploy the host's key_files entry with it, so the two can't drift apart.
    key_files_entry = {"version": protector.key_version, "path": key_file, "algorithm": protector.algorithm.name}
```

The files can go straight to another host instead, as a tar archive to a remote tar's standard input -
or all of them as one JSON file, for `JsonSecretsFileReadOnlyCache`, with `write_json_secrets` (a
path) or `write_json_secrets_to_stream` (to `ssh -T host sudo -n tee /etc/myapp/secrets.json`):

```python
async def deliver() -> None:
    ssh = await asyncio.create_subprocess_exec("ssh", "-T", "host", "sudo", "-n", "tar", "-x", "--no-same-owner", "-f", "-",
                                               "-C", "/etc/myapp/secrets", stdin=asyncio.subprocess.PIPE)
    await writer.write_protected_secret_files_async(ssh.stdin)  # or write_protected_secret_files_to_stream(popen.stdin)
    ssh.stdin.close()
    if await ssh.wait() != 0:  # a tar that stopped part-way unpacked part of the set
        raise RuntimeError(f"The remote tar failed with exit code {ssh.returncode}.")
```

The archive is PAX, which GNU tar and bsdtar (macOS, Windows' `tar.exe`) both read: one regular file
per secret in file-name order, mode 0644, owned by whoever unpacks it with `--no-same-owner`. The
JSON is laid out byte for byte as .NET's `WriteJsonSecrets` writes it (two-space indent, the
platform's line ending, file-name order, no escaping of `+`), so either port's file is the other's.
The DEK goes to `hkdfguard wrap` or `seal-dek` the same way, from a `bytearray` zeroed once written - never a `str`:
`write_dek(popen.stdin)` or `await write_dek_async(process.stdin)`. Open a `Popen` pipe with
`bufsize=0`, so the key isn't copied into a buffer of Popen's own; an asyncio transport copies what
it is given until it is sent, which this library can't zero. A raw pipe may take only part of a
write when a signal arrives; the writes carry on until every byte is taken. Check the child's exit
code all the same: only it knows whether what it read was whole.

A set is delivered whole or not at all. When `pull_secrets` finds no value for some of the secrets
named, it raises `KeyNotFoundError`, and every write refuses the incomplete set with `RuntimeError`,
so a host never runs with some secrets missing - unless the writer was made with
`allow_partial=True`. `write_protected_secret_files` writes every file to a temporary name and
flushes it to disk before moving any into place, so a run that fails part-way (a full disk, say)
leaves the folder's last release as it was. The folder must be a folder itself, not a symbolic link,
and on Linux and macOS belong to the user writing or to root; a new one is created `rwxr-xr-x`.

A name is the store's name for a secret, optionally followed by `#` and a key of the JSON object it
holds; each secret is read once however many of its keys are listed. Its file name is the name with
every `/` and `#` replaced by `__`, and the value is encrypted bound to that file name, the name
`FilePerSecretCache` decrypts it under. A name the store can't hold, or whose file name
`FilePerSecretCache` couldn't read, is refused when the writer is made. A pull reads every secret,
then reports every missing one at once with `KeyNotFoundError`, keeping the rest; any other failure
keeps nothing. A value that isn't UTF-8 text is refused, since the protector encrypts text. As in
the caches, each value is taken out of the store's response before the SDK can parse it, and reaches
`PipelineDataProtector.encrypt` as UTF-8 bytes in a bytearray that is zeroed - never as a `str`.

| Store | Distribution | Reads with |
|---|---|---|
| AWS Secrets Manager | `hkdfguard-pipeline-awssecretsmanager` | `GetSecretValue`, through a botocore client of its own or yours, with a `before-parse` handler |
| Azure Key Vault | `hkdfguard-pipeline-azurekeyvault` | Get Secret, through a `SecretClient` of its own with a per-retry pipeline policy |
| Google Cloud Secret Manager | `hkdfguard-pipeline-googlesecretmanager` | `AccessSecretVersion` on the client's gRPC channel, with the writer's own response deserializer |
| HashiCorp Vault | `hkdfguard-pipeline-hashicorpvault` | GET on the KV path (version 1 or 2), with the token from a `VaultTokenSource` |

`hkdfguard-pipeline`'s README shows how to add another store; each store's README covers its
names, options and errors. [Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md)
walks through a whole run: the key file's folder beneath a key file root, the naming rules, signed
delivery with `hkdfguard seal-dek` (recommended) or plaintext delivery to `hkdfguard wrap`, the
`key_files` entry the pipeline emits, and reading the values on the host.

## Resolving configuration templates from the caches

`hkdfguard-integration-configurationresolver` fills the `${name}` items in a template, such as a
connection string, with secrets from any `ProtectedReadOnlyCache`. It is the port of .NET's
`HkdfGuard.Integration.ConfigurationResolver`, together with the parts of
[ConfigurationResolver](https://github.com/runsecure/configurationresolver-dotnet) it uses, in one
distribution:

```python
from hkdfguard.integration.configurationresolver import ConfigurationItemReader, ConfigurationResolverBuilder, DefaultToken

token = DefaultToken()  # "${", "}", and "$" escapes: "$${x}" is the text "${x}"
reader = ConfigurationItemReader(token)
reader.read_keys(template)  # only the keys of this trusted template may be resolved

resolver = ConfigurationResolverBuilder().with_token(token).with_reader(reader).add_protected_cache(caches).build()
written = resolver.resolve(template, destination)  # UTF-8 into a bytearray, zeroed if it fails
```

Each value is decrypted straight into the destination, or into a `bytearray` that is zeroed, and
never becomes a `str`. `ResolvingProtectedCacheCollection` is a `ProtectedReadOnlyCache` over several
sources that resolves a value holding items, from a source added with `templates=True`, on its first
lookup, from every source, and keeps the result encrypted under the key ring until `invalidate` or `clear`. See
[Resolve configuration templates from protected caches](docs/how-to/resolve-configuration-templates.md).

## Building

Uses a [uv](https://docs.astral.sh/uv/) workspace:

```
uv sync                 # create .venv with every package (editable) and the dev tools
uv run pytest           # all tests
uv run ruff check packages
uv run mypy packages    # strict
uv build --all-packages --build-constraints build-constraints.txt --require-hashes # wheels and sdists into dist/
```

## Releasing

`.github/workflows/ci.yml` tests every pull request, and every push to `main`, on Linux, Windows and
macOS with Python 3.12 to 3.14, lints, and builds and checks the packages.
`.github/workflows/release.yml` publishes the metapackage and all twenty-three component distributions
to PyPI, and as a GitHub Release, with Sigstore-signed build provenance. It is started by hand, from
`main`, never by pushing a tag, as hkdfguard-dotnet's is, and no PyPI token or signing key is stored.

### Cutting a release

1. Run `python scripts/set-version.py <version>`, then `uv lock`. That sets the version in the root and
   every `packages/*/pyproject.toml`, and pins every dependency on a sibling distribution to exactly
   that version. Add a `## <version>` heading with the release's notes to `docs/release-notes.md`, and
   merge it all to `main`.
2. Start the **Release** workflow from `main`, on GitHub (Actions > Release > Run workflow) or with:

   ```bash
   gh workflow run release.yml --ref main -f version=1.0.0
   ```

3. Approve the `pypi` environment when asked. Check the version and commit first: nothing after this
   can be undone.

Never create the `v<version>` tag or the `release/<version>` branch by hand: the workflow creates both.
It refuses a version other than the one every `pyproject.toml` has, one without release notes, and one
that already has a tag or a file on PyPI. It runs CI, builds, and checks and attests the distributions.
Once approved, it checks them again, creates the signed tag and the branch in one push, and uploads to
PyPI. Then it publishes the GitHub Release, and checks that PyPI serves the files it built. Every job
after the build checks the files' SHA-256 digest against the build's before using them. Versions `0.x`,
and any with an `a`, `b`, `rc` or `dev` part, are published as GitHub pre-releases.

The `release/<version>` branch marks what was released, and is a place to prepare a fix for it.
Releases themselves are only ever cut from `main`.

### Rehearsing on TestPyPI

Tick **Rehearse** when starting the workflow, or add `-f testpypi=true`. It runs the same build and
checks and uploads to [test.pypi.org](https://test.pypi.org), and does nothing else: no tag, no branch,
no GitHub Release and no PyPI. It can run from any branch, and needs no release notes.

```bash
gh workflow run release.yml --ref develop -f version=1.0.0.dev1 -f testpypi=true
```

A file on TestPyPI can't be replaced either, so once the code has changed, rehearse it under a new
version: `1.0.0.dev2`, set on a branch with `scripts/set-version.py`.

### If a release fails

Use **Re-run failed jobs** on the same run. That keeps the files already built. Don't start a new run
for the same version once its tag exists; it is refused.

| Failed in | What exists | What to do |
|---|---|---|
| Any job before publish | Nothing public | Re-run the failed jobs, or fix `main` and start a new run. |
| publish, before the tag | Nothing public | The same. If GitHub refuses the tag because `main`'s workflows have changed since the run started, start a new run. |
| publish, after the tag | The tag, the branch, perhaps some files on PyPI | Re-run the failed jobs and approve again. A tag, branch or file already there is checked and kept, never replaced. |
| github-release | Everything on PyPI | Re-run the failed jobs. |
| verify-published | Everything on PyPI | If it timed out, re-run it later. If a file differs, yank it on PyPI and investigate. |

PyPI uploads are not atomic, so one can stop part way. The re-run uploads only what is missing, and only
after checking that every file already there is, byte for byte, the one this run built. If a tagged
version can't be completed, leave its tag and release a new version.

### Verifying a release

Verify a downloaded file against the workflow that made it, run from `main`, since `--repo` alone accepts
anything any workflow or branch of the repository attested:

```bash
gh attestation verify <file> --repo runsecure/hkdfguard-python \
  --signer-workflow runsecure/hkdfguard-python/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

Add `--source-digest <commit>` to pin it to the commit the version's tag points at. Versions up to 0.9.2
were released from their tag: use `--source-ref refs/tags/v<version>` for those.

The tag is signed by the release workflow's own identity, through Sigstore, whose signatures GitHub may
label "Unverified". Check it with [gitsign](https://github.com/sigstore/gitsign):

```bash
gitsign verify-tag v1.0.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/runsecure/hkdfguard-python/.github/workflows/release.yml@refs/heads/main
```

### Building and checking locally

`python scripts/check-dist.py dist --tag v1.0.0` runs the same checks locally after the `uv build` above: one wheel and
sdist per distribution, one version, exact sibling pins, each wheel installing only its own subpackage, and each
sdist holding only its own source, `pyproject.toml`, `README.md` and `LICENSE` - no tests or test data.

The build backend, hatchling, and everything it installs are pinned by version and hash in
`build-constraints.txt`; CI and the release build with `--build-constraints build-constraints.txt
--require-hashes`, so the wheels that are attested and published come from a known backend, not
whatever PyPI serves that day (`uv.lock` doesn't cover the isolated build environment). The file's
header says how to regenerate it for a newer hatchling.

### One-time setup

These are GitHub and PyPI settings, not code, and the release depends on every one. PyPI and the release
app trust the environment's and the workflow file's *names*, not the file's contents. What makes that
safe is that the environment accepts only `main`, and `main` accepts only pull requests that pass CI.

1. **Main ruleset.** A ruleset for `main` that requires a pull request and CI's status checks, and blocks
   force pushes and deletion, with an empty bypass list. Check it applies: `gh api
   repos/runsecure/hkdfguard-python/rules/branches/main` must list those rules.
2. **Environment `pypi`** (Settings > Environments): deployment branches limited to `main` and no tags,
   you as a required reviewer, and administrators not allowed to bypass.
3. **Trusted publishers.** For each of the twenty-four projects (including `hkdfguard`), a
   [PyPI trusted publisher](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) (or a pending
   publisher for a new project) with owner `runsecure`, repository `hkdfguard-python`, workflow
   `release.yml` and environment `pypi`. 0.9.4 adds four projects that need a pending publisher before
   its first release: `hkdfguard-native-interop`, `hkdfguard-native`, `hkdfguard-cryptoprovider-managed`
   and `hkdfguard-cryptoprovider-pipelineagent`. The projects 0.9.4 removed (`hkdfguard-keywrapping-v1`,
   the four `hkdfguard-keywrapping-*` KMS wrappers and `hkdfguard-cryptoprovider-aesgcm256`) stay at
   0.9.2 and get no further releases.
4. **Release app.** In the organization's settings (Developer settings > GitHub Apps), an app that can be
   installed only on this account, with no webhook and one repository permission: Contents, read and
   write. Install it on this repository. Under Credentials > Workload federation, add a policy for this
   repository, workflow file `.github/workflows/release.yml`, branch `main`, event `workflow_dispatch`,
   and the extra claim `environment` = `pypi`. Set the repository variable `RELEASE_APP_CLIENT_ID` to its
   client ID. Don't create a private key: the workflow signs in without one.
5. **Tag rulesets.** Two for `v*` tags: one that restricts creations, with the release app alone on its
   bypass list, and one that restricts updates and deletions and blocks force pushes, with an empty
   bypass list. A bypass covers a whole ruleset, so with only one the app could also move or delete a tag.
6. **Release branch ruleset.** One for `release/**` branches that blocks force pushes and deletion, with
   an empty bypass list.
7. **To rehearse:** an environment `testpypi`, and on test.pypi.org the same publishers as in step 3, with
   environment `testpypi`.

With a sole maintainer, leave the main ruleset's required approvals at 0 and **Prevent self-review** off:
GitHub doesn't let you approve your own pull requests. That stops a mistake, a stray tag and a workflow
that was never merged. It doesn't stop someone who takes over the maintainer's account.

## Pipeline agent tests

`hkdfguard-cryptoprovider-pipelineagent` is tested end to end against the real `hkdfguard-pipeline`, on
Linux. The tests need no installed library or provisioned service, only a checkout of
`hkdfguard-native-linux` and Rust to build it with:

```bash
scripts/check-pipeline-agent.sh ../hkdfguard-native-linux
```

`uv run pytest` alone reports them as skipped. CI runs the script against a commit of
`hkdfguard-native-linux` pinned in `ci.yml`. Nothing moves that commit automatically: when
`hkdfguard-pipeline` changes, update it there, so that CI tests the agent against the new tool.

## Native integration tests

The native tests make real calls into this platform's native library. Calls that need a KEK run
only against a service provisioned beforehand (every platform's library refuses to create a KEK on
its own); without one they are reported as skipped, never as passed. Once a service is chosen, a
missing or failing library is a test failure.

Every library reads key files only beneath its key file roots (status -40 otherwise), so the tests
write key files in a new folder beneath one, removed afterwards:

- **Linux:** `/var/lib/hkdfguard/keys/<user>-tests`, which `sudo scripts/provision-linux-test-key.sh`
  creates, owned by the test account, mode 0700; tests that need it are skipped, saying why, while it
  is missing or untrusted.
- **macOS:** `~/.hkdfguard/python-tests`, created 0700 on first use, inside the development-mode root.
  A Mac with a policy installed must list `~/.hkdfguard` in `KeyFileRoots`.
- **Windows:** `<first key file root>\<user>-tests` (by default `C:\HkdfGuardKeys\<user>-tests`), which
  `scripts/provision-windows-test-key.ps1` creates.

The test that a key file outside every root is refused runs on Windows always, and on Linux and
macOS only with `HKDFGUARD_TEST_KEY_FILE_ROOTS=1` (set it where the installed library enforces
roots). On Linux its folder is `$XDG_RUNTIME_DIR/hkdfguard-tests`, or `~/.cache/hkdfguard-tests`
without a trusted one; elsewhere pytest's `tmp_path`. What the native tests share - the
default test service, how it is chosen, these folders and the macOS deadline below - is in
`packages/hkdfguard-native-interop/tests/hkdfguard_test_support.py`.

Each platform also has its own native suite, matching the other HkdfGuard ports. Every test in them
is skipped, with the reason, where its platform, library or service isn't there:

| Suite | Runs on | Gated on |
| --- | --- | --- |
| Windows: the installed-library, `hkdfguard_kek_exists` and process-hardening tests in `test_windows_loader.py` and `test_process_hardening.py` | Windows | `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll` (and `hkdfguard.exe`) installed |
| Linux: `test_linux_loader.py` (loader against the real filesystem and dynamic linker) | Linux | the system tests need only Linux; the installed-library tests need the `libhkdfguard1` package |
| Every platform: `test_native_runtime.py` (`HkdfGuardNative` against the installed library: key files and wrapped keys under each algorithm, and the refusals callers rely on) | Linux, macOS, Windows | a provisioned test service; key-file tests also need the folder above; wrapped-key tests a library that exports them (0.9.4 or later) |
| macOS: `test_macos_native.py` (loader against the real filesystem and Security framework, and the provisioning tool) | macOS | the installed `libhkdfguard.dylib` (system-wide or per user) and `hkdfguard` beside it, where a test needs them; the first native call also needs the provisioned test KEK or `HKDFGUARD_TEST_SERVICE` |

On a Linux TPM host, provision the test services once with `sudo scripts/provision-linux-test-key.sh`,
run from the account that runs the tests (`--remove` removes the policy it wrote), then run with the
variables it prints:

```bash
HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
HKDFGUARD_TEST_SERVICE_OTHER=com.hkdfguard.integration.test.221.other \
HKDFGUARD_TEST_KEY_FILE_ROOTS=1 uv run pytest
```

**Windows.** Install the HkdfGuard native package, then provision the test KEK
`com.hkdfguard.integration.test.221` once, from an elevated PowerShell at the repository root:

```powershell
./scripts/provision-windows-test-key.ps1
```

The script runs the installed `hkdfguard.exe provision`, after checking it is the signed
tool from its fixed install location (the same publisher, pinned root and Artifact Signing profile
the library's own loader requires). It is safe to re-run: an existing KEK is re-verified, not
replaced. It also retires the legacy per-platform test KEK `com.hkdfguard.native.windows.test`,
which no test uses any more, after asking (`-KeepLegacyKey` keeps it). `-Remove` retires the test
KEKs instead, each only after `hkdfguard status` confirms its fingerprint; `-WhatIf` shows what
either would delete. Afterwards the tests find the KEK on their own:

```powershell
uv run pytest
```

If the KEK exists but your account may not use it, add the account to the `HkdfGuardUsers` group
(then sign out and in), or run the tests elevated.

**macOS.** Provision `com.hkdfguard.integration.test.221` with the installed
`hkdfguard provision --service-name com.hkdfguard.integration.test.221`; the tests
then find it on their own, asking that tool (which never prompts) whether it is provisioned. The
first call from Python into a KEK the tool created can show a keychain dialog: click "Always
Allow". That first call is made with a 60-second deadline, so a dialog nobody answers fails the
run, saying so, rather than hanging it; in a session with no UI the library reports
`KEK_ACCESS_DENIED` (-18) instead, so run the tests from a logged-in session.

**Any platform.** Every platform's default test service is `com.hkdfguard.integration.test.221`.
Name another provisioned service in `HKDFGUARD_TEST_SERVICE`; it always wins over the default,
and setting it means the native tests must run. Set `HKDFGUARD_TEST_SERVICE_OTHER`
to a second provisioned service to test cross-service isolation against a different KEK (otherwise
that test uses a service that is never provisioned):

```bash
hkdfguard provision --service-name hkdfguard.integrationtest   # elevated on Windows
HKDFGUARD_TEST_SERVICE=hkdfguard.integrationtest uv run pytest
```

The tests only ever use a provisioned KEK: they never create or delete one.

**Process hardening.** `NativeProcessHardening.apply()` hardens the whole test process, so its tests
in `test_process_hardening.py` (Windows and Linux) run only with `HKDFGUARD_TEST_PROCESS_HARDENING=1`,
and only where the platform's native library is installed. Run them in their own pytest process:

```bash
HKDFGUARD_TEST_PROCESS_HARDENING=1 uv run pytest -k "apply_on_windows or apply_on_linux"
```

## Secret cache integration tests

Each `hkdfguard-cache-*` distribution has an integration test that reads a real secret. It is
reported as skipped, never passed, until the secret is named. Set the matching `..._SECRET_JSON`
variable to the JSON object the secret holds, and the tests also compare the whole value and every
key with it. The variables are the ones the .NET and Java tests read, from the environment or the
settings file. A settings file names secrets and test values only, never a credential, and
`.gitignore` excludes it.

| Store | Variables | Settings file | Signs in with |
|---|---|---|---|
| AWS Secrets Manager | `HKDFGUARD_TEST_AWS_SECRET_NAME`, `HKDFGUARD_TEST_AWS_SECRET_JSON` | `aws.test.properties` | the access keys in the environment, else `~/.aws/credentials` only |
| Azure Key Vault | `HKDFGUARD_TEST_AZURE_SECRET_ID`, `HKDFGUARD_TEST_AZURE_SECRET_JSON`, `HKDFGUARD_TEST_AZURE_SEPARATE_SECRETS` | `azure.test.properties` | `DefaultAzureCredential` |
| Google Cloud Secret Manager | `HKDFGUARD_TEST_GOOGLE_SECRET_NAME`, `HKDFGUARD_TEST_GOOGLE_SECRET_JSON` | `google.test.properties` | Application Default Credentials |
| HashiCorp Vault | `HKDFGUARD_TEST_VAULT_ADDR`, `HKDFGUARD_TEST_VAULT_TOKEN` (environment only), `HKDFGUARD_TEST_VAULT_SECRET_NAME`, `HKDFGUARD_TEST_VAULT_SECRET_JSON` (environment only), `HKDFGUARD_TEST_VAULT_CACERT` | `vault.test.properties` | the token |

```bash
uv run pytest packages/hkdfguard-cache-awssecretsmanager packages/hkdfguard-cache-azurekeyvault \
              packages/hkdfguard-cache-googlesecretmanager packages/hkdfguard-cache-hashicorpvault
```

The how-to guides set up each store:

- [AWS Secrets Manager](docs/how-to/run-aws-secrets-manager-cache-integration-tests.md)
- [Azure Key Vault](docs/how-to/run-azure-key-vault-secret-cache-integration-tests.md)
- [Google Cloud Secret Manager](docs/how-to/run-google-secret-manager-cache-integration-tests.md)
- [HashiCorp Vault](docs/how-to/run-hashicorp-vault-cache-integration-tests.md)

Every other secret cache test runs against a fake store, reached through the store's own client
where it has one, and sends nothing over the network.
