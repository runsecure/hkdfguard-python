# Release notes

## 0.9.5 (pre-release)

The first release since 0.9.2: the Python packages had no 0.9.4. Where these notes say 0.9.4, they mean
the native library or hkdfguard-dotnet.

The native HkdfGuard libraries now do the encryption and decryption. On a host, every data
encryption key (DEK) stays inside the native library, in protected memory: Python hands the
library a service name and a key file's path, never reads the key file, and never holds the DEK.
Every DEK, from any pipeline, reaches the host through the `hkdfguard` tool, and certificate
passwords on Linux come from `hkdfguard protect`. Each key uses AES-256-GCM or ChaCha20-Poly1305.

This release matches hkdfguard-dotnet 0.9.4: values written by either decrypt with the other, and
a pipeline in one language can deliver a DEK to a host running the other.

### Host requirements

- **The native library 0.9.4 or later** on every host: Linux, macOS and Windows. The loaders
  refuse anything older. On Linux the version is the one the library states itself, which it does from
  0.9.5 on. For 0.9.4 it is the installed dpkg or RPM package's, so a 0.9.4 library copied from the
  container overlay image or the tarball is refused; 0.9.5's loads.
- **Key files wrapped by 0.9.4.** Its wrapped payload records when the DEK was created. A key file
  or protected-secret file written by an earlier build fails with `InvalidKeyFileError` (status
  -35, "must be wrapped again"). Deliver the DEK to `hkdfguard wrap` again, or redeploy.
- **Key files beneath a key file root.** The library opens a key file or protected-secret file
  only beneath a folder its policy allows. On Linux the defaults are `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys` (`[key_files] roots`); on macOS `/Library/Application Support/HkdfGuard/keys`
  (`KeyFileRoots`); on Windows `%SystemDrive%\HkdfGuardKeys` (`KeyRootPaths`). Any other path fails
  with `PermissionError` (status -40, `FileOutsideRoots`). Give each service its own folder there,
  such as `/etc/hkdfguard/keys/com.company.orders/`, or add its folder to the policy. Setting the
  roots replaces the defaults.
- **Windows: room for locked key memory.** The library locks each open key into RAM, 28 KiB per
  key file or native ephemeral key, and Windows' default working set fits about six. A process
  that holds more than two or three keys at once calls the new
  `NativeSessionMemory.reserve(sessions)` (`hkdfguard-native-interop`) once at startup; otherwise
  the key past what fits fails with `CryptographicError` (status -118, `MemoryProtectionFailed`).

### Packages

| 0.9.2 | 0.9.5 | |
|---|---|---|
| `hkdfguard-keywrapping-v1` | **`hkdfguard-native-interop`** (`hkdfguard.native.interop`) | Loads the native library, with its load protections, and binds its C API: `HkdfGuardNative`, `NativeCapabilities`, `NativeStatus` |
| (new) | **`hkdfguard-native`** (`hkdfguard.native`) | `NativeCryptoProviderFactory` (key files and native ephemeral keys) and `NativeSecretSource` |
| `hkdfguard-cryptoprovider-aesgcm256` | **`hkdfguard-cryptoprovider-managed`** (`hkdfguard.cryptoprovider.managed`) | In-memory keys: `InMemoryCryptoProvider` and `ManagedCryptoProviderFactory` for managed ephemeral keys, and the pipeline's `PipelineDataProtector` |
| (new) | **`hkdfguard-cryptoprovider-pipelineagent`** (`hkdfguard.cryptoprovider.pipelineagent`) | `PipelineAgent`: on Linux, a pipeline's secrets encrypted and its DEK sealed by the native `hkdfguard-pipeline` tool (0.9.5 or later), so the DEK never enters Python |
| `hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` | removed | A DEK reaches a host only through `hkdfguard wrap` |

The `hkdfguard` metapackage now installs twenty-three distributions. The removed and renamed
distributions stay on PyPI at 0.9.2 and get no further releases; uninstall them when upgrading.

Every dependency on a sibling distribution is now pinned to the release exactly
(`hkdfguard-cache==0.9.5`). The distributions are released and tested together: upgrading the
metapackage, or any one component, now upgrades every sibling it needs, where before
`pip install -U hkdfguard` left installed siblings at their old versions. Mixing components from
different releases is refused by the installer; upgrade them together.

Releases are now built from `main` by a workflow started by hand, which also creates the version's tag.
To verify a file of this version or later, pass `gh attestation verify` the option `--source-ref
refs/heads/main`, where 0.9.2 and earlier need `--source-ref refs/tags/v<version>`.

The sdists now hold only each package's source, `pyproject.toml`, `README.md` and `LICENSE`. Tests,
which couldn't run from an sdist, and their test data (certificates and keys among it) are no longer
shipped, and the metapackage's sdist no longer carries every component's metadata files.

DEKs from a store's pipeline are delivered to the host and wrapped there. See
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md). For certificate passwords,
see [Protect a certificate's password](how-to/protect-a-certificate-password.md).

### Building a ring

```python
from hkdfguard.dataencryptionkey import KeyRingBuilder
from hkdfguard.native import NativeCryptoProviderFactory

with (KeyRingBuilder()
        .with_service_name("com.company.orders")
        .with_crypto_provider_factory(NativeCryptoProviderFactory())
        .with_key_file(1, "/etc/hkdfguard/keys/com.company.orders/v1.key")  # AES-256-GCM by default
        .with_ephemeral_key(2)
        .build()) as ring:
    ...
```

- `with_algorithm(AeadAlgorithm)` sets the ring's default algorithm, which is `AES_256_GCM` if not
  set. `with_key_file` and `with_ephemeral_key` can each name their own algorithm.
  `with_ephemeral_key_storage(EphemeralKeyStorage)` chooses managed or native ephemeral keys.
  `HkdfGuardOptions` has the same settings (`algorithm`, `ephemeral_key_storage`, and `algorithm`
  on each `key_files` entry).
- `with_service_name` is required whenever the ring has a key file or a native ephemeral key.
- `build()` opens each key file in the native library straight away. A missing, untrusted or
  unusable key file fails the build, not the first `encrypt`. It also refuses the same key file
  (by full path) at two versions, and the same key file under two algorithms in one process.
- **Removed:** `with_key_wrapper`, `with_key_refresh_interval`, `with_max_refresh_failures`,
  `with_fail_open_on_refresh_failure` and `with_key_file_max_age_days`, with the matching
  `HkdfGuardOptions` settings (`key_refresh_interval`, `max_refresh_failures`,
  `fail_open_on_refresh_failure`, `key_file_max_age_days`), which are now refused as unknown.
  `KeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy`, `AesGcmCryptoProvider` and
  `TrustedKeyFile` are gone.

### Set in the native policy, not in Python

- **Refresh and fail-open.** The library refreshes each key's session itself, under the
  `[session]` table: `refresh_seconds` (60 by default), `max_refresh_failures` (3),
  `allow_fail_open` and `idle_seconds` (900). While a key is suspended, every `encrypt` and
  `decrypt` raises `CryptographicError`, which says to see the native audit log.
- **Key age.** The `[payloads]` limits measure the DEK's own authenticated creation time:

  ```toml
  [payloads]
  encrypt_max_age_seconds = 31536000   # stop encrypting with a DEK after a year
  ```

  Past it, `encrypt` raises `EncryptionLimitReachedError`, and values still decrypt.
  `max_age_seconds` stops decryption too. Neither limit is set by default. When a limit is
  reached, the library writes audit event 2014.
- **Sessions.** A process may hold the policy's `max_sessions` key file sessions (8 by default)
  and `max_wrapped_sessions` native ephemeral keys (16 by default).

### Values

The stored format is unchanged: `enc::v<n>::<base64>`. Inside Python, a ciphertext is held as its
value: the base64 of `nonce ‖ ciphertext ‖ tag` as ASCII bytes, exactly the text after
`enc::v<n>::`. `CryptoProvider` and `DataEncryptionKey` take and return values, so a host does no
base64 work of its own. `DefaultFormatProvider.parse` refuses base64 that isn't canonical (missing
padding, or non-zero unused bits) with `EncryptedFormatError`, as the native library does.

### Features

- **ChaCha20-Poly1305** alongside AES-256-GCM, chosen per key: native keys, managed keys and the
  pipeline. A ChaCha20-Poly1305 value from the pipeline decrypts on the host.
- **Native ephemeral keys** (`EphemeralKeyStorage.NATIVE`): the library generates and wraps the
  DEK, and the ring holds only the wrapped payload.
- **Early rotation.** When the current ephemeral key can no longer encrypt, the ring rotates at
  once on a worker thread, at most once a minute, instead of waiting for its schedule
  (`HkdfGuardEventId.EPHEMERAL_KEY_ROTATION_STARTED`).
- **`PipelineDataProtector(format_provider, key_version, algorithm)`** replaces
  `AesGcmPipelineDataProtector`. It generates its own DEK, and no public API accepts one, so no DEK
  is ever shared by two pipeline runs. `write_dek` and `write_dek_async` feed `hkdfguard wrap
  --dek-stdin` on the host, or `hkdfguard seal-dek --dek-stdin` for signed delivery; the host's
  `hkdfguard wrap --dek-envelope-file` accepts an envelope only from a signer its policy pins.
  They hand over the DEK itself, never the ChaCha20-Poly1305 subkey.
- **`NativeSecretSource`** for certificate passwords, on Linux only (macOS and Windows keep the
  certificate in the keychain or certificate store, which needs no password). Secret names are
  1-64 lowercase `[a-z0-9._-]`.
- **`HkdfGuardNative.capabilities()`**, which reports what the installed library supports.
- **Native key logging** through the factory's logger: key access suspended (event 15) and resumed
  (16), encryption limit reached (17), past `encrypt_max_age_seconds` (18) and past
  `max_age_seconds` (19). Events 3-5 and 11-12, logged by the removed refresh loop and key-file
  age check, are not reused.
- **Certificate thumbprints.** `CertificateOptions.thumbprint` pins the certificate to load by its
  SHA-1 or SHA-256 hash (case, spaces, `:` and `-` ignored), wherever it comes from. With it, a
  store's `subject` may be left out. A certificate that isn't the one pinned is refused with
  `ThumbprintMismatchError`. As in .NET.
- **The secret-store caches remember a missing secret for 5 seconds.** Every lookup of a name the
  store doesn't hold, or of a key its secret lacks, used to call the store again. Now one call
  answers for `miss_lifetime`, an argument of every remote cache: 5 seconds by default, at most an
  hour, and `timedelta(0)` for the old behaviour. So a secret created after a lookup missed it can
  take up to 5 seconds to appear. A failed fetch is never remembered, and at most 1,024 names are.
  As in every port.
- **Log fields have the other ports' names.** A record's event id is `event.id` (was
  `hkdfguard_event_id`, and `event_id` in the Vault client), and its .NET name is the new
  `event.name`. `BACKGROUND_TASK_TERMINATED` is event 22 (was 13). Update any log query or alert
  that uses them. A managed key's encrypt and decrypt spans now carry `hkdfguard.algorithm`.

### Fixes

- **Remote cache secret bodies refuse a secret property in another case.** `SecretJsonBody`
  matched `SecretString`, `SecretBinary`, `value` and path steps by exact case, and skipped a
  property that differed only in case, which an SDK might still have read into a `str`. Such a
  property is now refused with `InvalidSecretDataError`; other properties are left alone, as before.
  A name written entirely in `\uXXXX` escapes is refused too.

- **A closed `NativeCryptoProvider` refuses new calls at once.** While another call was still in
  flight, `close()` left the provider admitting new `encrypt` and `decrypt` calls, so under steady
  concurrent traffic a closed or retired key kept working. They now raise `ObjectClosedError`.

- **A Vault address without a port connects to the host it was checked as.** `http.client` read a
  port off a bare IPv6 host, so `http://[::ffff:7f00:1]/` passed the loopback check and then
  connected to `[::ffff:7f00]:1`, and `http://[::1]` failed. The scheme's port is now always given.
  An address with an `@` anywhere is refused, not only in its host part, and a message quotes none
  of it: `https://admin:1234?x@vault.example.com` was quoted as `'https://admin:1234'`.

- **The Windows native loader refuses every definite revocation.** Besides `CERT_E_REVOKED`, the
  revocation pass now refuses `CRYPT_E_REVOKED` and `TRUST_E_EXPLICIT_DISTRUST`, which it treated as
  "couldn't check". An ACE granting write attributes on the library's path is refused too.

- **Vault models, `JsonValue` and `VaultResponse` no longer print secrets.** A generated model's
  `repr()` showed every field (`AppRoleLoginRequest(role_id='role', secret_id='...')`), a
  `JsonValue`'s its whole JSON text, and a `VaultResponse`'s its data, so logging one, an assertion
  diff or an error reporter capturing locals wrote credentials or KV plaintext out. A model now shows
  only which fields are set, a `JsonValue` only its kind and size, and a response leaves out `data`,
  `auth` and `wrap_info`. **`str(json_value)` no longer gives JSON text: call
  `json_value.to_json_text()`.**

- **The Vault client generator refuses a spec that could inject code.** `info.version` went raw into
  a comment heading every generated file, and each path raw into method docstrings, so a newline or
  triple quote in a tampered `openapi.json` became code in the published client. The version must
  now be a plain version, and a path only the characters Vault's paths use; paths in docstrings are
  escaped as all other prose is.

- **A crafted certificate file can't stall the loader.** The PKCS#12 and PEM parser re-read the
  same bytes at every level of nesting and kept every element, so a file under 1 MiB took seconds of
  CPU and over 200 MiB of memory to refuse. Each byte is now parsed once, a file may hold at most
  10,000 DER elements in all its layers, a constructed OCTET STRING may nest at most 3 deep, and an
  object identifier's arc at most 20 octets (a longer one raised `ValueError` in place of
  `InvalidCertificateFileError`). Such files are refused in milliseconds.

- **Linux provider keys: `tpm2` and `pkcs11` only, and the key file is read through `TrustedFile`.**
  `LinuxOpenSslProviderOptions.provider` took any name, so `default` loaded a plaintext PEM key
  without `AllowUnprotectedPrivateKey`, and `ssl` read the key file straight from its configured
  path, with no check on who could write it. **`Provider` must now be `tpm2` or `pkcs11`**, with a
  key of its own kind: a `pkcs11:` URI for pkcs11, a key file for tpm2. A tpm2 key file is read
  through `TrustedFile` under the loader's `file_trust`, must hold one `TSS2 PRIVATE KEY` PEM block
  and nothing else, and reaches `ssl` as a copy in the private temporary directory. `ssl` gets a
  password callback that refuses, so a key wanting a password or PIN fails at load time instead of
  OpenSSL prompting on the terminal. A `pin-value` is refused anywhere in a `pkcs11:` URI - in the
  path as well as the query, in any case and percent-encoded - where only the query was checked, and
  the scheme is matched in any case. No validation message repeats `KeyUri`.

- **Certificate documentation.** `LoadedCertificate.decrypt` steers callers to OAEP: PKCS #1 v1.5
  decryption of data an attacker sends is a Bleichenbacher oracle on the key, a store key included.
  `create_ssl_context` notes that a server context leaves `verify_mode` at `CERT_NONE`, and
  `AllowUnprotectedPrivateKey` that `TrustedFile` checks who can write a plain key, not who can read it.
  `AllowUnprotectedPrivateKey` is no longer described as development-only: it is the setting for a
  plain key a container's orchestrator mounts from its secret store, as a Kubernetes TLS secret is.

- **Smaller hardening.** An `algorithm` outside a C `int` is refused before the native call, where
  ctypes kept only its low 32 bits. Managed decryption zeroes the result whatever stops it, not only
  a failed tag. Managed keys (`InMemoryCryptoProvider.create`, `PipelineDataProtector`) are generated
  straight into their `bytearray`, from `/dev/urandom` or `BCryptGenRandom`, rather than through an
  immutable `bytes`. A value's version longer than 11 characters is `EncryptedFormatError`, where a
  raised `max_encrypted_length` let `int()` raise its own `ValueError`. Closing a managed key or a
  `PipelineDataProtector` while another thread is encrypting or decrypting with it zeroes the key when
  the last such call ends, not under it; `close()` does not wait.

- **AWS and Azure responses must be for the secret asked for.** The caches and pipeline writers
  check the response's secret name (Secrets Manager's `Name`, exactly; the name in Key Vault's
  `id`, ignoring case as Key Vault does, and only under `secrets/`) and raise `CryptographicError`
  otherwise, keeping nothing from it.

- **System libraries are never searched for.** The trust checks call into libc on Linux, libSystem
  on macOS and kernel32 on Windows. libc and libSystem are now taken only as the copies the process
  already runs on (`RTLD_NOLOAD`), and kernel32 only from System32, never from python.exe's folder
  first, so a planted copy can't answer the checks. (Python's `TrustedFile` uses `os` on Linux and
  macOS and never loaded a libc of its own.)

- **macOS: the native loader no longer trusts a folder administrators can rearrange.** `/`, `/Library`,
  `/Library/Application Support` and `/Users` could be writable by `wheel` or `admin`, so a process
  of an administrator's could, with no password, rename the install's folder aside between its
  verification and its loading. **Group write is now accepted there only if the folder is also
  sticky, and an extended ACL entry for a group is refused on every folder.** The folders macOS
  27.3 ships pass as they are. If one is refused, run `sudo chmod g-w` on it, or `chmod -a` for an
  ACL entry.

- **`verify_private_folder` refuses a path holding `..`** on Linux and macOS, with a `ValueError`. It checked the
  path with `..` removed as text, but the system resolves `..` after following symbolic links, so a
  caller that then wrote to the path it had passed could write to a folder that wasn't checked. Pass
  `os.path.abspath`'s result, and write to that same path. The pipeline writers already did.

- **macOS extended ACLs are enforced.** `TrustedFile` and the macOS native library loader read
  only the mode bits, so `chmod +a "user:someone allow write"` gave write access they didn't see.
  Each now reads the path's own ACL: `TrustedFile` refuses an allow entry giving a write right to
  anyone but root, a trusted user or a trusted group; the loader, to anyone but the install's
  owners. Deny entries, read-only grants and inherit-only entries are ignored. **A key file, TLS file or install folder
  with such an entry is now refused**; remove it with `chmod -a`.

- **Linux POSIX ACLs are enforced, and the opened file must be the one checked.** On Linux,
  `TrustedFile` read only the mode bits. With an ACL those show only the mask, so a folder
  `root:deploy 0775`, with `deploy` trusted and a leftover `setfacl -m u:www-data:rwx`, passed while
  `www-data` could replace what was in it. `TrustedFile` now reads each path's
  `system.posix_acl_access` and refuses a named user or group entry with write, after the mask, for
  anyone but root, a trusted user or a trusted group. **A file or folder with such an entry is now
  refused**; remove it with `setfacl -x`. On Linux and macOS the opened file is then matched to the
  checked one (device, inode, owner and mode), and is opened without blocking, so a FIFO swapped in
  can't hang the read. A path that names a file as a folder (`/etc/app/key/`) is refused, as the
  kernel refuses it. **A file on NFS, SMB, a virtual machine's shared folder, or a
  macOS volume that ignores ownership is now refused**, since the owners and modes shown there can't be
  relied on. So is one on a FUSE filesystem or macOS volume, such as a disk image, that anyone but root
  or a trusted user mounted.

- **Windows `TrustedFile` checks a path's form before looking it up.** A UNC path holding a short
  name (`\\server\share\x~1`) went to `GetLongPathNameW`, which contacts the server, before UNC
  paths were refused; the file was opened before its folders were checked, so a missing file in an
  untrusted folder was reported missing rather than refused. Now the form is checked on
  `GetFullPathNameW`'s string alone, the folders before the open, and the file is opened with
  `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. `FilePerSecretCache` and `JsonSecretsFileCache`
  check the form before their constructors look the path up (`TrustedFile.require_local_path`).
  `NEVER_TRUSTED` adds All Services, Terminal Server User, NTLM Authentication and Authentication
  authority asserted identity.

- **macOS: every `DYLD_*` variable is refused, and the native library's dependencies are checked.**
  The loader refused five `DYLD_*` variables and, for `DYLD_LIBRARY_PATH`, only a folder holding a
  `libhkdfguard.dylib`; `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH` were ignored,
  and the check ran after the signature check had loaded CoreFoundation and Security. **Any `DYLD_*`
  variable but the `DYLD_PRINT_*` diagnostics now refuses the load, checked first.** Every image the
  library names must be an absolute path in dyld's shared cache, and after `dlopen` each must be
  loaded under that name. A fat library with more than one arm64 slice is refused, and the version
  and dependencies are read again from the image dyld mapped, so an old slice beside a current one
  can't pass the version check.

- **Linux: an unreadable startup environment refuses the load.** When `/proc/self/environ` couldn't
  be read - a process made non-dumpable, as some sandboxes and privilege-dropping code do - the
  loader checked only `os.environ`, missing an `LD_LIBRARY_PATH` the process started with and later
  removed. It now reads `/proc/self/environ` at import as well and uses that copy, and refuses to load
  when it has neither. Import `hkdfguard.native.interop` before making the process non-dumpable.

- **`NativeSessionMemory.reserve` keeps a hard working-set limit hard.** It always set both limits
  soft, clearing a hard limit the process or its job had set. Each limit now stays the kind it was.

- **Azure error responses can't carry a secret into an exception.** `SecretClient`'s
  `HttpResponseError` quotes up to 2 KiB of a failed response, and the cache logs it. A hostile
  endpoint's 203 holding `{"value": ...}` put the value in that text. Both capture policies now read
  at most 64 KiB of a response other than a 200, and pass on only Key Vault's own error, a single
  top-level `error` object. Any other body is replaced by an error with the code `ResponseWithheld`
  that names only the status, as in .NET and Java.
- **Azure refuses `verify_challenge_resource`, `connection_verify` and a `vault_url` with a path.**
  With the first turned off, a `vault_url` that isn't Key Vault's received the bearer token. The
  cache and the writer now refuse both options, and a `vault_url` that isn't https, or holds a path,
  query, fragment or credentials.
- **The AWS writer's own client must use https.** It takes its endpoint from `AWS_ENDPOINT_URL`,
  `AWS_ENDPOINT_URL_SECRETS_MANAGER` or the profile, and now refuses one that isn't https. A client
  you pass is left to you.
- **A static Vault token outlives the key it was protected under.** A `StaticVaultToken` was encrypted
  once, so when the ring retired that key (after about two days with the default rotation and
  retention), every request failed until a restart. `HashiCorpVaultSecretCache` now has it encrypted
  again each time the ring rotates. For a `VaultClient`, which has no ring, use the new
  `StaticVaultToken.keep_current(token_protector, key_ring)`, or pass `key_ring` to
  `StaticVaultToken.protect` or `VaultClientOptions.from_environment`. The error for a token whose key
  has retired now says so.
- **A token lookup no longer returns the token.** `VaultClient` gave the `id` that `auth/token/lookup`
  and `lookup-self` answer with, the live token, as plain data. It is now overwritten with `*` before
  the response is parsed, as is any other response's `data.id` that equals the request's token or the
  client's own. `read_raw` still gives Vault's response as it was sent.
- **Failures are logged and traced without secrets' names.** The caches, the pipeline's protector and the
  template collection logged a failure, and recorded it on their spans, with its message as it was,
  naming the secret even with sensitive logging off. With it off, each name the failure could quote is
  now replaced with `[redacted]`, however it is escaped, and the log record and span carry the
  exception's type and message but no traceback or cause. **The exception raised to the caller is
  unchanged.** `ComponentTelemetry.logged_error` does the same for a cache of your own, and a cache that
  looks a name up under another has a `logged_names` method
  (`hkdfguard.diagnostics.NameDeriver`). A failed re-encryption now marks its span as an error.
- **`VaultClient` logs paths only while sensitive logging is on.** A KV path ends in the secret's name,
  and events 1 (`Retrying`) and 2 (`FollowingRedirect`) logged it. With sensitive logging off they show
  `[redacted]` in its place, and a redirect's scheme, host and port alone.
- **Names in error messages are quoted.** The cache's duplicate-name error and the pipeline writers'
  "answered a request for secret" errors quote names with `repr()`, so CR or LF can't forge a log
  line, and cut a store-supplied name at 256 characters. The AWS, Azure and Google caches' errors no
  longer quote what the store answered with, only "another secret".
- **Vault timeouts are deadlines.** A socket timeout bounds each read, so a Vault or proxy answering a
  byte at a time held a request far past its timeout (a 1-second timeout returned after 8 seconds).
  The client, the secret cache and the pipeline writer now shut the connection down at the deadline
  - during the TLS handshake too - and refuse an answer that completes after it.
- **A 404 is "missing" only in Vault's shape.** The secret cache and pipeline writer read a 404 as no
  secret only when its body lists an empty `errors` array, or for KV version 2 a `data` object with
  `metadata`. A gateway's `{}` or `{"message":"no Route matched"}` raises `VaultRequestError` rather
  than making every secret silently missing.
- **Every Vault integration warns of an unverified certificate.** The warning (event 3) moved from
  `VaultClient` into the connector the cache and writer share, and now also covers a context that
  requires a certificate but doesn't check the host name (`check_hostname=False`).
- **Vault's error text is bounded in messages.** An exception message quotes at most 8 errors of 512
  characters, with control and formatting characters (CR, LF, ESC, bidirectional overrides)
  escaped. `VaultResponseError.errors` keeps the full list.
- **`VaultClient` retries less where a retry could repeat an action.** `sys/wrapping/unwrap` and
  `rewrap` are recognised under a namespace prefix, with a trailing slash, or percent-encoded. A
  `POST` is no longer replayed after a 5xx or a connection lost once sent, since a write may be
  made twice; `VaultRetryOptions(replay_writes=True)` restores vault-client-go's behaviour.
- **`VaultClient` redirects to Vault's own host only on its own port.** Another port may be another
  service. List the host in `redirect_hosts` to follow it to any port.
- **`VaultClient` JSON limits.** A response is read into at most a million JSON values, and a
  number whose exponent `Decimal` can't hold raises `VaultJsonError`, not `decimal.InvalidOperation`.
- **A pipeline delivers a set whole or not at all.** After a pull that found values missing, every
  write method of `SecretPipelineWriter` and the store writers raised nothing and delivered the
  rest. They now raise `RuntimeError`. Pass `allow_partial=True` to a writer to deliver what was
  found, as before.
- **`write_protected_secret_files` stages every file first.** Every file is written to a temporary
  name and flushed to disk before any is renamed into place, so a run that fails part-way, such as
  on a full disk, leaves the folder's last release as it was. The folder is refused with
  `PermissionError` if it is a symbolic link or junction, or if anyone but the user writing and
  administrators could change it or swap it for another. **On Windows that includes most folders made
  directly under a drive's root**, which let every signed-in user modify them, and a folder whose permissions let anyone else
  change only the files created in it. A new folder is created `rwxr-xr-x` whatever the umask, and the files
  are written and renamed relative to the folder opened, so a link swapped in meanwhile can't
  redirect them.
- **Short writes to a stream are finished.** A raw pipe (`Popen(..., bufsize=0).stdin`) can take
  only part of a write when a signal arrives, and the archive, JSON or DEK lost the rest. The
  `..._to_stream` methods and `PipelineDataProtector.write_dek` now write until every byte is taken,
  and raise `OSError` if the stream takes none. `write_dek_async` waits for the transport to send
  the DEK before zeroing it. The README examples now check the child's exit code.
- **Windows device names are refused as secret file names.** `FilePerSecretCache.is_valid_name` and
  the pipeline writers now also refuse a name ending in `.`, and `CON`, `PRN`, `AUX`, `NUL`,
  `COM0`-`COM9` and `LPT0`-`LPT9`, in any case and with any extension (`aux.txt`), on every
  platform, matching .NET.
- **Async template lookups no longer block on earlier sources.** `ResolvingProtectedCacheCollection`'s
  `decrypt_async` found each of a template's values without blocking, then resolved it by asking
  every source again synchronously, so a remote source ahead of the one holding a value made a
  blocking fetch on the event loop. Each value is now read only from the source found holding it.
- **`invalidate` forgets every case spelling.** The collection keeps `conn` and `Conn` apart, and
  `invalidate("conn")` left `Conn` holding the value resolved before a rotation. It now forgets every
  spelling of the name that differs only in ASCII case.
- **`FilePerSecretCache` matches names ignoring ASCII case on every platform**, as values are bound
  and as .NET does: `DB-PASSWORD` finds the file `db-password` on Linux too. Every spelling shares one
  cached value, where a filesystem that ignores case had one cached for each, without limit.
- **A resolving collection can't cache one value once per spelling of its name.**
  `ResolvingProtectedCacheCollection` keeps at most eight spellings (`MAX_CACHED_SPELLINGS`) that
  differ only in ASCII case, forgetting the oldest; it kept every one.
- **`ConfigurationKeyError` can be pickled**, so it crosses a process pool with its key, code and
  position.
- **`FilePerSecretCache` refuses names that differ only in case.** A value is bound to its name
  ignoring ASCII case, so on Linux the files `db-password` and `DB-PASSWORD` authenticate as each
  other, and a copy of one served as the other's secret. While the folder holds two such files,
  looking up either name, or any other spelling of it, raises `PermissionError` and caches nothing.
  The docstring, which said each spelling was authenticated separately, is corrected.
- **`hkdfguard-diagnostics` needs `opentelemetry-api` 1.45.2 or later**, which fixes a ReDoS in
  `traceparent` parsing (CVE-2026-126360); 1.45.1 was allowed.
- **An OpenSSL provider is loaded only from root's locations.** `hkdfguard-options-certificate` loads
  the `tpm2` or `pkcs11` provider into this process, and `TPM2OPENSSL_TCTI` (a module path),
  `PKCS11_PROVIDER_MODULE`, `OPENSSL_MODULES`, `OPENSSL_ENGINES`, `OPENSSL_CONF` and
  `OPENSSL_CONF_INCLUDE` could each make it run any module, as `LD_PRELOAD` could. Before loading a
  provider it now raises `PermissionError` unless each names a location only root can modify, and it
  holds `LD_LIBRARY_PATH`, `LD_PRELOAD` and `LD_AUDIT` to the native loader's rules. A bare TCTI or
  module name, found by the dynamic linker's search, is unaffected. `hkdfguard-securefile` gains
  `TrustedFile.require_root_controlled` for the check.
- **Key file paths in configuration must be fully qualified.** `HkdfGuardOptions.validate` now
  reports a relative `key_files` path, which `KeyRingBuilder` resolved against the working
  directory, so the key opened depended on where the service started. `KeyRingBuilder.with_key_file`
  itself still takes a relative path, as .NET's does.
- **`JsonReader` checks its `length`.** A length outside the buffer raised `IndexError` partway
  through reading; it now raises `ValueError` up front, and a length that isn't an int `TypeError`.
- **Hardening flags are range-checked.** `harden_process` refuses flags outside an unsigned 32-bit
  int, which ctypes would have truncated, as `algorithm` already was.
- **`max_resolution_depth` carries a security warning.** Above 1, whoever can write a value a
  template uses can make it name another secret. The docstring and how-to now say so; the default
  stays 1, and `ResolvingProtectedCacheCollection` always resolves one level.
- **macOS checks the native library's revocation.** After the signature check, the loader runs it
  again with `kSecCSEnforceRevocationChecks`. A signing certificate or notarization macOS reports
  revoked is refused; any other result, such as no network, lets the library load, as on Windows.

- **Linux refuses a dynamic-linker variable that isn't UTF-8.** `LD_LIBRARY_PATH`, `LD_PRELOAD` or
  `LD_AUDIT` holding other bytes now refuses the load, rather than being checked through a
  stand-in. Only those variables are decoded.

- **arm64 Linux listings are read strictly.** glibc 2.39's `ld-linux-aarch64.so.1 --list` prints
  the listed object first with no name (`(0x…)`), which was already skipped; an address that isn't
  hex is now refused, on any line.

- **Vault errors keep secrets out of logs.** An environment variable that can't be read
  (`VAULT_ADDR`, say, which can hold credentials) is named but not quoted, by the message or by
  the error it was raised from. An address refused for holding credentials, a query or a fragment
  was quoted whole, with them; it's now quoted without them. A response body that isn't Vault's
  error list is no longer quoted in `VaultResponseError`'s message; it's in `raw_response_bytes`.
  `request_url` and `redirect_location` on Vault's errors hold no user info, query or fragment.

- **Plain http to `localhost` requires it to resolve to loopback.** An `http` Vault address, or
  redirect, was allowed by the name `localhost` alone. It's now allowed for a loopback IP address,
  or for `localhost` only when every address it resolves to is loopback. This applies to the
  client, the secret cache and the pipeline writer.

- **Vault TLS files are read through `TrustedFile`.** `VaultTlsOptions`' CA certificate file and
  directory, client certificate and key, and trust and client key stores (`VAULT_CACERT`,
  `VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`) were read with no check on who could
  write them, so whoever could add a CA certificate could intercept the token. Each is now refused,
  with a `ValueError` caused by the `PermissionError`, unless only administrators, and the
  principals the new `VaultTlsOptions.file_trust` names, could have written it and the folders
  above it. **This refuses files a deployment or developer owns until `file_trust` names that
  account** (`VaultClientOptions.from_environment(..., tls_file_trust=...)` for the environment's
  files). Each file may be at most 1 MiB. The client key and the key stores are read into a buffer
  zeroed once parsed. `hkdfguard-integration-hashicorpvault` now depends on `hkdfguard-securefile`.
- **Certificate and key files are read through `TrustedFile`.** `CertificateOptionsLoader` read a
  PKCS#12 file, a PEM certificate and its key, and a Linux provider's certificate file with no check
  on who could write them, so whoever could replace one chose the certificate presented or trusted,
  or the key. Each is now refused with `PermissionError` unless only administrators, and the
  principals the loader's new `file_trust` names, could have written it and the folders above it.
  **This refuses files a deployment or developer owns until `file_trust` names that account**:
  `CertificateOptionsLoader(passwords, file_trust=KeyFileTrust(unix_user_ids=[1001]))`. Each file may
  be at most 1 MiB (it was 4 MiB); a larger one is still `InvalidCertificateFileError`.
  `hkdfguard-options-certificate` now depends on `hkdfguard-securefile`.

- **A certificate file holding a private key is refused.** A PEM `File.Path` or a
  `Linux.CertificateFile` with any `... PRIVATE KEY` block in it, encrypted or not, was read for its
  certificates and the key ignored: a key left where certificates go, checked and protected by
  nothing. It now raises `InvalidCertificateFileError`. **This refuses a combined certificate-and-key
  PEM file** (`cat tls.crt tls.key`) as the certificate; split it.
- **A PKCS#12 file read without a password must be protected too.** With `RequirePrivateKey` off and no
  `File.PasswordSecretName`, `CertificateOptionsLoader` read a file with no integrity MAC, or with a
  private key in the clear. It now raises `InvalidCertificateFileError`, as it already did with a
  password, unless `File.AllowUnprotectedPrivateKey` is set. As in the .NET port. A MAC checked with no
  password is computed under the empty one, as anyone can: it shows the file is whole, not who wrote it.
  The file's owner and permissions are what protect the certificate; set `Thumbprint` to pin it.
- **A Vault key store its password doesn't protect is refused.** `VaultTlsOptions` opened a PKCS#12
  trust or client key store with no MAC (`openssl pkcs12 -nomac`), or with a private key in the clear
  (`-keypbe NONE`), whatever password it was given. Each now raises `ValueError`; export the store
  again with a password. `CertificateOptionsLoader` already refused both.
- **Linux: the executable's `DT_RPATH` is checked** before the native library loads, as
  `LD_LIBRARY_PATH` is. The dynamic linker searches it for the library's dependencies when the
  executable has no `DT_RUNPATH`. **This affects python-build-standalone's Python, which uv installs
  by default**: its `DT_RPATH` is `$ORIGIN/../lib`, so one installed under a user's home folder is
  refused with `PermissionError`. Install it as root where only root can write
  (`UV_PYTHON_INSTALL_DIR=/opt/python`), or use the distribution's Python. The `python` Docker
  image's has a `DT_RUNPATH`, so it's unaffected.
- **A Vault 404's `metadata` must be an object.** A KV version 2 404 read as a missing secret when
  `data.metadata` was `null` or a string, or `errors` was `null`. Each now raises `VaultRequestError`.

- **Cached values outlive their key's retirement.** Once the ring retired a superseded ephemeral
  key, a value cached under it raised `KeyNotFoundError` for the rest of the process. Now
  `ProtectedCache` re-encrypts its values under the new key when the ring rotates, before the old
  key retires; a value that can't be re-encrypted is logged as an error and keeps its key. A
  `RemoteSecretCache` drops every value under a retired key, all of a secret's keys at once, and
  fetches the secret again, through one fetch however many lookups find it.
  `ResolvingProtectedCacheCollection` resolves a template again. `KeyRing.add_rotation_callback`,
  a no-op by default, lets any cache do the same: the ring holds each callback weakly and runs it
  on the thread that added the new key.

- **A Vault 200 without the secret's data is an error.** A body such as `{}`, `{"data":null}` or a
  proxy's own JSON read as a secret with no keys, so a `ProtectedCacheCollection` went on to answer
  from its next source. `HashiCorpVaultSecretCache` and `HashiCorpVaultSecretPipelineWriter` now
  raise `InvalidSecretDataError` unless the body holds `data.metadata` (KV version 2) or `data`
  (version 1). A version whose `data` is null beside its metadata is still missing.
  `SecretJsonBody.capture_keys` takes the object to require as `required_object`.

- **Cache decrypts are counted and logged.** Every decrypt of a `ProtectedCache` or a
  `RemoteSecretCache` counts once in `hkdfguard.cache.operations`, with operation
  `hkdfguard.cache.decrypt` and result `success`, `not_found` or `error`, so a dashboard that sums the
  counter without filtering by operation will rise. A value that was found but doesn't decrypt is
  logged as `OPERATION_FAILED` (event 2). Collections and the file caches count no decrypts.

- **"Completed" (event 1) is logged only once it has.** With sensitive logging on, a cache logged
  it before the operation ran, so a failed add or fetch logged both "completed" and "failed". It now
  follows a successful add or add_or_update, or a fetch or file load that returned, whether or not it
  found the secret; a failure logs only event 2.

### Stricter checks

- **Per-user macOS installs need `allow_mac_user_install()`**, called before the library loads.
- **Linux checks the native library's version**, as [Host requirements](#host-requirements) says.
- **A key ring is refused in a forked process.** `KeyRing.get_current()` and in-memory encryption raise
  `RuntimeError` in a child of `os.fork`: both processes would count one key's encryptions apart.
  Build the ring in the child, or use the `spawn` start method.
- **Malformed text is refused.** A `str` with an unpaired surrogate raises `ValueError` instead of being
  encrypted as U+FFFD, and so does a configuration value that isn't UTF-8. `Utf8.encode` now does this
  itself, so `Utf8.encode_strict` is gone: call `encode`.
- **Key versions must be integers**, for the pipeline's protector too.
- **Folders are checked before one is created below them.** A pipeline writer checks the deepest existing
  folder first. Private keys briefly written to the temporary folder need one only this user can
  change, or one with the sticky bit: set `TMPDIR` where `/tmp` is a world-writable mount without it.
  `verify_private_parent` (`hkdfguard-securefile`) makes the check for any caller.
- **Trusted files are refused on cluster filesystems too**: Lustre, GPFS, BeeGFS, OCFS2, GFS2, OrangeFS,
  PanFS, StorNext, ACFS and Ibrix, whose owners and modes another machine can set. Move the file to a
  local disk.
- **Vault: a path that could reach Vault's own API is refused.** A mount path with a `sys`, `auth` or
  `identity` segment raises `ValueError`, and so does such a secret path for KV version 1. If an engine
  really is mounted there, set the new `allow_reserved_mount_segments`; the mount path's first segment is
  refused even so. A cache lookup of such a name raises too, rather than reporting the secret missing, so
  a collection doesn't go on to its next source.
- **Vault: the environment no longer chooses the CA.** `from_environment` raises `ValueError` while
  `VAULT_CACERT`, `VAULT_CACERT_BYTES` or `VAULT_CAPATH` is set. `SSL_CERT_FILE` and `SSL_CERT_DIR` are
  ignored for Vault, with a warning, so a host that finds its CA only through them now fails to connect.
  Give the certificates in `VaultTlsOptions`, or pass `allow_ca_from_environment=True`, which allows all
  five and logs each one used. Without `from_environment`, `VaultTlsOptions.allow_environment_trust_store`
  allows the `SSL_CERT_*` pair.
- **Vault, also.** The new option `require_https`; an `ssl_context` with `keylog_filename` is refused; at
  most 64 KiB of an error response is read, so parsing one can't outlast `request_timeout`; a
  request for a wrapped response is retried only when Vault can't have acted on it.
- **Certificates.** A context from `LoadedCertificate.create_ssl_context` no longer writes its session keys
  to the file `SSLKEYLOGFILE` names. Set its `keylog_filename` to debug.
- **Azure and AWS.** The Azure clients ignore the environment's proxy and CA settings unless
  `client_options` has `use_env_settings=True`, and always ignore `SSLKEYLOGFILE`. An AWS client with a plain http endpoint off this
  machine, or with `verify=False`, is refused.
- **Release tags are signed**, and the README's verification command names the workflow and tag.

### Pipeline names and template escapes

- **Secret names that can't collide.** A pipeline writer refuses, when it is made, a secret name
  that holds `__`, has `_` beside a `/` or `#`, has an empty part, or has `/` or `#` in its key, and
  any two names whose file names differ only in case: each would share a file with another name.
- **`write_protected_secret_files(folder, replace_existing=False)`** writes nothing if any of its
  files is already in the folder, in any case, so separate runs can't replace each other's files.
  Each file is still written to a temporary file and renamed over it; the temporary file now has a
  short random name, so a secret name near 255 characters writes.
- **Template escapes.** `ResolvingProtectedCacheCollection` resolves a template source's value
  when it holds the escape `$${`, not only when it holds a `${...}` item, so an escaped `${` is
  unescaped there too.
