# hkdfguard-python security review findings

Review date: 2026-12-22. Branch `feature/AddNativeEncryptDecrypt`, commit `1514187`.

## Scope and how to read this

A full-source security review of all 22 distributions found no critical or high issues, 6 medium, 26 low and a set of informational items. Each finding below gives the location, the behaviour, how it was checked and a fix, so it can be resolved without the original review session.

- **Reviewed:** branch `feature/AddNativeEncryptDecrypt` at commit `1514187`, every file under `packages/*/src`, plus `scripts/`, `.github/workflows/`, the `pyproject.toml` files and the git history. Line numbers refer to that commit.
- **Paths** are relative to the repository root. `P/` stands for `packages/`.
- **Status words:** *Reproduced* means a proof of concept ran against the repo’s code. *Confirmed* means the code path was traced end to end by reading. *Plausible* means it depends on a condition that could not be verified, which is named.
- **Limits of the reproductions:** the review host had Python 3.14 and no `uv`, so the repo’s 3.12 `.venv` did not load. Proofs of concept ran in scratch environments, some with a stand-in for the AEAD. The proof-of-concept scripts stayed on the review machine and are not needed to apply the fixes.
- **Platforms:** only Linux code was executed. Windows and macOS code was read, never run.
- **Threat model:** a lower-privileged local user, an attacker who can modify or swap ciphertext at rest, a hostile or compromised secret store or network peer, and someone who controls non-secret configuration. Code running as the same user with full control is out of scope.

## Summary

No path was found by which a lower-privileged local user loads an impostor native library, an attacker gets one secret served under an unrelated name, or the library itself writes a secret value, key or token to a log. The six medium findings are the ones to resolve first.

| ID | Area | Finding | Status |
| --- | --- | --- | --- |
| M1 | Certificates | A key file under 1 MiB can cost about 4 minutes of CPU or 236 MB before any MAC or password check | Reproduced |
| M2 | Vault generator | A hostile `openapi.json` injects code into the generated client | Reproduced |
| M3 | Vault models | Generated models and `JsonValue` print credentials and secret data in their `repr` | Reproduced |
| M4 | Packaging | Sibling packages depend on each other with no version constraint | Confirmed |
| M5 | Trusted files | Linux POSIX ACLs are never examined | Reproduced |
| M6 | macOS loader | `DYLD_LIBRARY_PATH` directories and the library’s dependencies are never trust-checked | Plausible |

### Suggested order

1. **Small, self-contained fixes:** L3 (one line), M2 (two fields), M3 (generator template), L2, L5, L20.
2. **Remaining mediums:** M1, M5, M4, M6.
3. **Claimed protections not delivered:** L1, then L4 and L6 to L10. Where a fix is not wanted, correct the README or docstring that makes the claim.
4. **Everything else:** L11 to L26, then the informational items.

Several fixes change behaviour shared with the .NET and Java ports (L6, and the AAD items under Informational). Coordinate those across the three before changing the format.

## Medium findings

### M1. Certificate DER parser: unbounded CPU and memory before authentication

- **Where:** `P/hkdfguard-options-certificate/src/hkdfguard/options/certificate/_der.py` lines 72-123 (`_read`), 50-54 (`children`), 166-193 (`octets`). Reached from `_pkcs12.py` 63-69 before `_verify_mac`, and from `_files.decrypt_pem_key`.
- **Behaviour:** `_read` parses everything under an indefinite-length element and discards it. `children()` restarts at depth 0, and `octets()` calls it at every nesting level up to 32. A constructed OCTET STRING nested about 30 deep around about 500,000 empty segments is re-parsed once per level. Separately, `children()` builds one `Element` per child, so a flat SEQUENCE of 2-byte elements amplifies memory about 225 times.
- **Impact:** availability only. A crafted 1,048,314-byte file took 242 s of CPU; a flat 1,048,573-byte SEQUENCE peaked at 236 MB. `load_async` parses on the calling thread, so the event loop blocks. The file must already be in a location `file_trust` accepts. `_pbe.py` 27-31 promises a file “can’t make loading it take minutes”; that budget covers KDF iterations only.
- **Status:** Reproduced by calling `_pkcs12.decode(data, None)`.
- **Fix:** parse each byte once (keep the children `_read` already parsed, or carry depth through `children()` and `octets()`). Add a per-file element budget, for example 10,000, shared like `IterationBudget`. Check `sequence()`’s maximum while iterating. Consider refusing constructed OCTET STRING nesting deeper than 3.
- **Related:** an OID arc longer than about 1,800 bytes makes `str(arc)` at `_der.py` 155 raise the builtin `ValueError`, which escapes as something other than `InvalidCertificateFileError`. Bound the arc size in `oid()`.

### M2. Vault client generator: code injection from the spec

- **Where:** `scripts/generate-vault-client.py`, `_header()` lines 415-417 and `_method()` lines 541 and 564.
- **Behaviour:** all other spec prose goes through `doc()` (lines 245-250), which escapes backslashes and triple quotes and collapses newlines. Two fields skip it. `info.version` is written raw into the `#` comment at the top of every generated file, so a newline turns the rest into module-level code that runs on `import hkdfguard.integration.hashicorpvault`. The path key is written raw into method docstrings, so `"""` in a path turns the rest into statements in the method body.
- **Impact:** arbitrary code in every consumer of the published package, but only if someone regenerates from a tampered `openapi.json` and misses the payload in a very large diff.
- **Status:** Reproduced by running the real `generate()` on a hostile spec; the injected files compiled and ran.
- **Fix:** validate `info.version` against `^[0-9A-Za-z.+-]{1,32}$`. Pass `operation.path` through `doc()` wherever it enters a docstring, and reject path keys outside `^[/A-Za-z0-9_{}.\-]+$`. Add a test that generates from a spec with hostile strings in every field and asserts the AST holds only expected node types.

### M3. Generated Vault models and `JsonValue` expose secrets in `repr`

- **Where:** `P/hkdfguard-integration-hashicorpvault/src/hkdfguard/integration/hashicorpvault/_generated/schema.py` (every model is `@dataclass(frozen=True, kw_only=True, slots=True)` with the default repr, for example `AppRoleLoginRequest` at line 138 and `KvV2ReadResponse` at 912); `_json.py` 436-443 (`JsonValue.__str__` returns the full JSON text and `__repr__` wraps it); `_response.py` 114 (`VaultResponse` repr includes `data`).
- **Behaviour:** `repr()` yields, for example, `AppRoleLoginRequest(role_id='role', secret_id='S3CR3T-ID')`, `UserpassLoginRequest(password='hunter2')` and `KvV2ReadResponse(data={'db-password': JsonValue("hunter2")}, metadata={})`.
- **Impact:** the library never formats these objects itself. A consumer’s `logger.debug("%r", response)`, a pytest assertion diff, or an error reporter that captures locals writes Vault credentials or KV plaintext to a log or telemetry backend.
- **Status:** Reproduced.
- **Fix:** have the generator emit `repr=False` plus a `__repr__` that shows only the class name and which fields are set. Make `JsonValue.__repr__` show only kind and size, and move serialisation from `__str__` to an explicit method. Give `VaultResponse` `field(repr=False)` on `data`, `auth` and `wrap_info`.

### M4. Sibling dependencies carry no version constraint

- **Where:** root `pyproject.toml` lines 9-32 and the `dependencies` of every `P/*/pyproject.toml`. `scripts/check-dist.py` 98-105 checks only that a sibling name is one of the 23, not its version.
- **Impact:** `pip install -U hkdfguard`, or an upgrade of one component, leaves installed siblings untouched, so a security fix in one distribution is not pulled in and untested version mixes run together. Each sibling also resolves by bare name from the index, so any of the 23 names not owned on PyPI at first publish could be squatted.
- **Status:** Confirmed in the files. PyPI ownership of the 23 names was not checked.
- **Fix:** pin siblings to the release (`==X.Y.Z`, or at least `>=X.Y.Z,<next minor`) and have `check-dist.py` require every sibling `Requires-Dist` to carry the build’s version. Register all 23 names before the first public release.

### M5. `TrustedFile` ignores POSIX ACLs on Linux

- **Where:** `P/hkdfguard-securefile/src/hkdfguard/securefile/_unix.py` lines 138-154 (`_require_trusted`) and 205 (`write_grants` is called only when `sys.platform == "darwin"`).
- **Behaviour:** on Linux only `st_mode`, uid and gid are judged. With an ACL present, the group bits of `st_mode` show the ACL mask. When the owning group is in `KeyFileTrust.unix_group_ids`, `S_IWGRP` is accepted, and any `user:X:rwx` or `group:Y:rwx` entry behind the mask is accepted with it.
- **Impact:** with, say, `/etc/app/secrets` as `root:deploy 0775`, `deploy` trusted, and a leftover `setfacl -m u:www-data:rwx`, the untrusted user can replace secret files and `TrustedFile` still passes the path. That user can also race the check-then-open in `_open_unix` (`_trusted_file.py` 207-213), which re-resolves the path and does no `fstat` afterwards.
- **Not affected:** `ADMINISTRATORS_ONLY` and any trust without group ids, where a write ACL turns `S_IWGRP` on and the path is refused. The native-library loader is also unaffected, because it requires no group write at all.
- **Status:** Reproduced with a real ACL on a 0775 directory.
- **Fix:** on Linux, read `system.posix_acl_access` with `os.getxattr` for every non-symlink component and apply the macOS grant rule to each `ACL_USER` and `ACL_GROUP` entry with write, ANDed with the mask; or refuse any component that has an extended access ACL. Add an `fstat` after the open that compares device, inode, owner and mode with the checked status. Document that NFSv4 ACLs are not visible.

### M6. macOS loader: dyld search paths and dependencies are not checked

- **Where:** `P/hkdfguard-native-interop/src/hkdfguard/native/interop/_macos.py` lines 292-311 (`refuse_shadowing`) and 136-140 (call order in `load`).
- **Behaviour:** `refuse_shadowing` refuses five DYLD variables outright. For `DYLD_LIBRARY_PATH` it only checks whether a directory holds a file named `libhkdfguard.dylib`. It does not check who can write those directories, does not refuse relative or empty entries, and ignores `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH`. It runs at line 140, after `verify_signature` (136) and `verify_not_revoked` (138) have already loaded CoreFoundation and Security. There is no post-load dependency check like Linux’s `verify_dependencies`.
- **Impact:** on a non-hardened Python with a DYLD path naming a directory a lower-privileged user can write, a planted file with a dependency’s leaf name could be loaded and see every DEK. The README’s “location, signature and dependencies are checked” holds on Linux only.
- **Status:** Plausible. The code path is confirmed; dyld’s leaf-name override behaviour on current macOS was not run.
- **Fix:** call `refuse_shadowing` first, before any `ctypes.CDLL`. Apply `verify_location`-style checks to every `DYLD_LIBRARY_PATH` and `DYLD_FALLBACK_*` entry, or refuse the variables. After load, walk `_dyld_image_count` and `_dyld_get_image_name` and require each bound image to be in the shared cache or a trusted path. Correct the README wording for macOS and Windows.

## Low findings: documented protections not delivered

Each of these contradicts a statement in the README or a docstring. Either fix the code or correct the statement.

### L1. Linux certificate provider key bypasses `TrustedFile`

- **Where:** `P/hkdfguard-options-certificate/src/hkdfguard/options/certificate/_loader.py` 293-296; `_loaded.py` 153-157; `_validator.py` 119-128 and 145-162; `_openssl_provider.py` 78-89.
- **Behaviour:** a non-`pkcs11:` `KeyUri` path is handed straight to `context.load_cert_chain` on every `create_ssl_context`. There is no owner, mode, symlink, size or regular-file check. `Provider` is validated only as `[A-Za-z0-9_-]+`, so `default` and `base` are accepted and a plaintext `PRIVATE KEY` PEM loads without `AllowUnprotectedPrivateKey`. No password callback is passed, so an encrypted PEM makes OpenSSL prompt on the controlling TTY.
- **Impact:** policy bypass and denial of service, not key substitution, because the key must match the trust-checked certificate. A FIFO at the path blocks `load_cert_chain`. README lines 53 and 521 say every key file is read through `TrustedFile`.
- **Status:** Reproduced with `Provider: "default"` and `"base"` and a mode 0666 key under `/tmp`. Plausible for `tpm2` and `pkcs11`, which were not installed.
- **Fix:** read the key file through `TrustedFile` with `file_trust`, require a provider PEM label (`TSS2 PRIVATE KEY`), and write the vetted bytes into the private temp directory as is done for `chain.pem`. Allow-list `Provider` to `tpm2` and `pkcs11`. Pass a password callback that fails.

### L2. The `pin-value` refusal is bypassed in the URI path

- **Where:** `_validator.py` 148-153 in the same package; `_openssl_provider.py` 101-107.
- **Behaviour:** only the query part is searched (`key_uri.partition("?")[2].split("&")`). pkcs11-provider treats path and query attributes alike, so `pkcs11:token=t;object=k;pin-value=1234` is accepted, and the PIN is then written into the `key-uri.pem` temp file on every context creation. A wrong-case scheme such as `PKCS11:...?pin-value=1234` is refused, but the messages at lines 155 and 159-161 echo the whole `KeyUri`, PIN included.
- **Status:** Validator behaviour reproduced. Provider parsing confirmed from upstream source, not run against a token.
- **Fix:** split on `;`, `?` and `&` and refuse `pin-value` anywhere, case-insensitively. Never echo `KeyUri` in a message.

### L3. `NativeCryptoProvider` stays usable after `close()`

- **Where:** `P/hkdfguard-native/src/hkdfguard/native/_provider.py`, `_enter` 247-252 and `close` 279-289.
- **Behaviour:** `close()` sets `_closed` and drops one reference. `_enter()` refuses only when `_references <= 0` and never reads `_closed`. If any call is in flight at close, every new `encrypt` or `decrypt` is admitted and keeps the count above zero for the next. `release_wrapped_key` is not called and the payload is not zeroed until a moment with no call in flight.
- **Impact:** under steady concurrent traffic a retired or closed key keeps working indefinitely. No key disclosure. The docstring promises later calls raise `ObjectClosedError`; the managed provider does refuse immediately.
- **Status:** Reproduced with the repo’s `FakeNativeAead`.
- **Fix:** `if self._closed or self._references <= 0: return False`. Add a test that closes with a call in flight and asserts a new call raises.

### L4. Vault timeouts are not deadlines

- **Where:** `P/hkdfguard-integration-hashicorpvault/src/hkdfguard/integration/hashicorpvault/_http.py` 220-226, 307-339, 391-392; `_client.py` 789-794 and 606-611.
- **Behaviour:** the socket timeout is set once to the time remaining, then one stdlib call performs many `recv()`s. The timeout applies to each `recv`. `getresponse()` reads up to 100 header lines and loops on `100 Continue` without limit; `readinto` loops until its buffer is full.
- **Impact:** a hostile Vault or proxy answering one byte at a time holds a request far past `timeout`. With a 1 s timeout, `exchange()` returned after 8.0 s and a slow-fed body completed successfully after 9.9 s. Concurrent lookups of the same secret share the fetch, so all stall. The class docstring says the timeout covers the connection, headers and whole body.
- **Status:** Reproduced against a local server.
- **Fix:** run a watchdog (a `threading.Timer`, or the existing `Abandon`) that calls `sock.shutdown(SHUT_RDWR)` at the deadline. Check `time.monotonic() > deadline` after `getresponse()` and after each `readinto`, so a late success is refused.

### L5. A proxy’s JSON 404 is read as “secret doesn’t exist”

- **Where:** `P/hkdfguard-cache-hashicorpvault/src/hkdfguard/cache/hashicorpvault/_cache.py` 209-217; `P/hkdfguard-pipeline-hashicorpvault/src/hkdfguard/pipeline/hashicorpvault/_writer.py` 208-216; `read_errors` in the integration package’s `_errors.py` 133-169.
- **Behaviour:** the test is `status == 404 and errors == []`. `read_errors` returns `[]` for any JSON object with no `errors` or `error` member, so `{}` or `{"message":"no Route matched"}` passes. The code comment says a proxy’s 404 is a failure, which holds only for non-JSON bodies.
- **Impact:** a gateway with a broken route makes every secret silently missing, with no exception or log. In a `ProtectedCacheCollection` the lookup falls through to the next source or a default.
- **Status:** Confirmed by running `read_errors` on those bodies.
- **Fix:** treat a 404 as missing only when the body has Vault’s shape: an `errors` member that is an empty array, or for KV v2 a `data` object with `metadata`. Anything else raises `VaultRequestError`.

### L6. Names differing only in ASCII case share one binding

- **Where:** `P/hkdfguard-abstractions/src/hkdfguard/abstractions/_rules.py` 94-113 (`aad_for` upper-cases a-z); `P/hkdfguard-cache/src/hkdfguard/cache/_file_per_secret_cache.py` 60-62 (docstring), 188 (AAD), 196-202 (exact-name lookup).
- **Behaviour:** the AAD is `PREFIX:ASCII_UPPER(name)`. On Linux `db-password` and `DB-PASSWORD` are different files and cache entries with the same AAD. The docstring says each spelling is “bound - and authenticated - separately”.
- **Impact:** an attacker who can swap ciphertext at rest copies one file over the other and the cache serves secret A under name B. It matters only where two secrets differ solely in case. The pipeline writer refuses such pairs in one run; direct users of `PipelineDataProtector.encrypt` or `create_protector(for_key(...))` are exposed.
- **Status:** Reproduced.
- **Fix:** correct the docstring, and either look up case-insensitively and refuse a folder holding two files that differ only in case, or document that case variants are one secret. Changing the AAD itself needs the .NET and Java ports to change too.

### L7. Short writes to the delivery stream are ignored

- **Where:** `P/hkdfguard-pipeline/src/hkdfguard/pipeline/_writer.py` 297-298 and 330-331; contract in `P/hkdfguard-abstractions/src/hkdfguard/abstractions/_streams.py`. The same pattern is in `write_dek` at `P/hkdfguard-cryptoprovider-managed/src/hkdfguard/cryptoprovider/managed/_pipeline.py` 186-219.
- **Behaviour:** the return value of `destination.write()` is discarded. The README and `docs/how-to/deliver-a-dek.md` tell users to open the pipe with `bufsize=0`, which makes it a raw `FileIO`. A blocking raw write larger than the pipe buffer returns a partial count when a signal with a Python handler arrives.
- **Impact:** a truncated tar or JSON is reported as delivered. A 256,000-byte archive of 120 secrets delivered 65,536 bytes; 32 members were extractable and the writer returned normally. The 44-byte DEK write is below `PIPE_BUF` and not affected on a blocking pipe.
- **Status:** Reproduced.
- **Fix:** loop until all bytes are written when `write` returns an int, or raise on a short count. The README examples near lines 609-627 should also check the child’s exit code.

### L8. Azure: a non-200 response carrying a secret is not redacted

- **Where:** `P/hkdfguard-cache-azurekeyvault/src/hkdfguard/cache/azurekeyvault/_capture.py` 65-68, and the same code in `P/hkdfguard-pipeline-azurekeyvault/src/hkdfguard/pipeline/azurekeyvault/_capture.py`. Sink: `P/hkdfguard-cache/src/hkdfguard/cache/_remote_secret_cache.py` 238-242 (`_fail`).
- **Behaviour:** only a 200 is captured and blanked. For any other status the body is read whole and the SDK raises `HttpResponseError`, whose text appends up to 2,048 characters of the body. `_fail` then records it on the span and logs it, with sensitive logging on or off.
- **Impact:** a 203 carrying `{"value": "..."}` put the value in the exception text. Real Key Vault does not do this, so it needs a hostile endpoint or intermediary. This is the one path found where a plaintext value becomes a `str`.
- **Status:** Reproduced through the writer; the cache’s logging path was traced.
- **Fix:** for a capturing request, blank a top-level `value` on every status, or replace non-200 content with a placeholder unless it parses as a Key Vault error object.

### L9. Linux loader skips the startup-environment check when `/proc/self/environ` is unreadable

- **Where:** `P/hkdfguard-native-interop/src/hkdfguard/native/interop/_linux.py` 544-551 (`read_initial_environment` returns `None` on any `OSError`), 290, 407, 121-124.
- **Behaviour:** when the process is non-dumpable and not root, `/proc/self/environ` cannot be opened. The loader then checks only `os.environ` and runs `ld.so --list` with an empty environment, while glibc still uses the `LD_LIBRARY_PATH` it captured at startup.
- **Impact:** if the service started with `LD_LIBRARY_PATH` naming a directory a lower-privileged user can write, and the application removed it from `os.environ`, a planted dependency’s constructor runs. `verify_dependencies` then refuses and unloads, but the “refused before any of its code runs” guarantee is lost.
- **Status:** Reproduced after `prctl(PR_SET_DUMPABLE, 0)`.
- **Fix:** treat an unreadable `/proc/self/environ` as a refusal (`PermissionError`), or read it once at import. Add a test for the `None` case.

### L10. Windows `TrustedFile` touches the filesystem and network before its checks

- **Where:** `P/hkdfguard-securefile/src/hkdfguard/securefile/_trusted_file.py` 165-170 (`full_path()` before `verify_path_form()`), 174 (`CreateFileW` before the ancestor walk at 181-193); `_win32.py` 148, 151-166, 197-198. Also `os.path.isdir` and `isfile` on the raw path in the constructors at `P/hkdfguard-cache/src/hkdfguard/cache/_file_per_secret_cache.py` 114-116 and `P/hkdfguard-cache-jsonsecretsfile/src/hkdfguard/cache/jsonsecretsfile/_cache.py` 131-133.
- **Behaviour:** a path containing `~` goes to `GetLongPathNameW` prefix by prefix before UNC paths are refused. The open follows reparse points and passes no `SECURITY_SQOS_PRESENT`. `_windows.py` 51-53 says no server named in a path is ever contacted.
- **Impact:** a configured path such as `\\attacker\s\x~1` makes the process authenticate to that SMB server before the refusal. Because the open precedes the walk, a missing file in an untrusted folder is a silent miss, where a present one is refused.
- **Status:** Confirmed by reading the call order; not run. That `GetLongPathNameW` contacts the server is from API knowledge.
- **Fix:** call `verify_path_form` on the `GetFullPathNameW` result before expanding short names. Run the path-form check before the constructor probes, or drop them. Check ancestors before opening, or open with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and `FILE_FLAG_OPEN_REPARSE_POINT` and verify `GetFileType == FILE_TYPE_DISK`.

## Low findings: other

In this section `VAULT/` stands for `P/hkdfguard-integration-hashicorpvault/src/hkdfguard/integration/hashicorpvault/`, `RESOLVER/` for `P/hkdfguard-integration-configurationresolver/src/hkdfguard/integration/configurationresolver/`, and `INTEROP/` for `P/hkdfguard-native-interop/src/hkdfguard/native/interop/`.

### Configuration resolver

- **L11. Nested expansion lets one secret pull in another.** `RESOLVER/_resolver.py` 181-226; option documented at 72-80. With `max_resolution_depth >= 2` a resolved value is re-scanned, gated only by the global allow-list. Whoever can write `username` sets it to `${password}` and gets `User=hunter2;Password=hunter2`. The default depth of 1 and `ResolvingProtectedCacheCollection` are not affected. Reproduced. Fix: add a security warning to the docstring and how-to, and consider restricting nested expansion to providers marked template-trusted.
- **L12. Async lookups still block on earlier sources.** `RESOLVER/_resolving_collection.py` 257-282 and 346; `_protected_cache_value_provider.py` 69. `_resolve` asks every source again with the synchronous `find_max_decrypted_length`, so each remote source ahead of the one holding the key makes a blocking network call on the event loop. The class docstring (66-69) says otherwise. Reproduced. Fix: decrypt each key from the source `_find_source_async` already identified, or run the resolve in `asyncio.to_thread`.

### HashiCorp Vault client

- **L13. The “certificate isn’t verified” warning exists only in `VaultClient`.** `VAULT/_client.py` 242-249. The cache (`P/hkdfguard-cache-hashicorpvault/.../_cache.py` 138) and writer (`P/hkdfguard-pipeline-hashicorpvault/.../_writer.py` 135) accept `insecure_skip_verify=True` or a `CERT_NONE` context silently. A context with `check_hostname=False` and `CERT_REQUIRED` is not flagged anywhere. Confirmed. Fix: move the check into `VaultConnector.__init__` and warn on `verify_mode != CERT_REQUIRED or not check_hostname`.
- **L14. Server error strings reach messages and logs unsanitised and unbounded.** `VAULT/_errors.py` (`read_errors`, `describe_status` 194-198); `_response.py` 225-241; `_client.py` 754-756. CR, LF and ESC survive, and through `VaultClient` a 5 MiB `errors` entry produced a 5,242,895-character exception message. Reproduced. Fix: cap entries used in messages (for example 8 entries of 512 characters), replace control characters, and keep the full list only on `.errors`.
- **L15. Port-less IPv6 addresses connect to a different endpoint than the one validated.** `VAULT/_http.py` 64-70; `_connection.py` 145-160 and 206-226; redirect targets at `_client.py` 707. `http.client` re-parses a bare IPv6 host and takes the last group as a port. `http://[::1]` always fails; `http://[::ffff:7f00:1]/` passes `is_loopback`, then connects in plaintext to `[::ffff:7f00]:1`. Reproduced on Python 3.14. Fix: always pass an explicit port and bracket IPv6 hosts; add tests for port-less `[::1]`.
- **L16. `redacted()` can quote a user name and numeric password prefix.** `VAULT/_connection.py` 157-158 and 187-203. `https://admin:1234?x@vault.example.com` raises a message quoting `https://admin:1234`. Reproduced. Fix: if the raw address contains `@` anywhere, quote nothing.

### Logging

- **L17. Secret names reach ERROR logs and span status with sensitive logging off.** `P/hkdfguard-cache/src/hkdfguard/cache/_cache.py` 84 raises `ValueError(f"An item with the name '{name}' has already been added.")`, logged at line 90 and recorded on the span through `P/hkdfguard-diagnostics/src/hkdfguard/diagnostics/_telemetry.py` 64-69 and 84-89. The name is interpolated raw, so CR or LF in it forges log lines. The “answered a request for secret ‘X’ with ‘Y’” errors in the AWS, Azure and Google caches and writers do the same with a store-supplied name. Reproduced. Fix: drop the name from the message and expose it as an attribute, or format it with `!r`.

### Pipeline writer and file caches

- **L18. The output folder is used with no ownership or symlink check.** `P/hkdfguard-pipeline/src/hkdfguard/pipeline/_writer.py` 232-233, 270-271, 525-556. `os.makedirs(folder, exist_ok=True)` takes the default mode (0o777 under umask 0), and a pre-planted folder symlink is followed; `O_NOFOLLOW` and `O_EXCL` protect only the last component. Only ciphertext is written, so the impact is clobbering another directory or deleting the delivered set. Reproduced. Fix: create with an explicit mode, refuse a folder that is a symlink or not owned by the current uid, and use `dir_fd` for the temp file and rename.
- **L19. Windows device names and trailing-dot names are valid secret file names.** `_writer.py` 496-503 and 559-568; `P/hkdfguard-cache/src/hkdfguard/cache/_file_per_secret_cache.py` 133-138 (`is_valid_name`). `con`, `NUL`, `COM1`, `aux.txt` and `a.` are accepted, and the writer uses a `\\?\` path that disables name normalisation. The expected result is an unreadable file and a missing secret, not a cross-served one. Acceptance reproduced; Windows effects not run. Fix: refuse names ending in `.` and the DOS device names, with or without extension, in both places.
- **L20. The other-case property guard is bypassed by an escaped name.** `P/hkdfguard-cache/src/hkdfguard/cache/_secret_json_body.py` 241-253. `_refuse_other_case` returns early when the escaped length exceeds 4 times the expected name’s length, but a name written entirely as `\uXXXX` is 6 bytes per character. A hostile response with `secretString` so spelled is neither refused nor redacted, and the value reaches the SDK as a `str`. Reproduced. Fix: bound by `6 * len`, or compare the unescaped length.
- **L21. No filesystem-kind check on POSIX.** `P/hkdfguard-securefile/src/hkdfguard/securefile/_unix.py` 66-135. Windows restricts files to local fixed drives; the POSIX walk trusts `lstat` on NFS, CIFS, FUSE and removable media, where another party asserts ownership. Plausible. Fix: document it, or refuse components on network, FUSE or removable filesystems using `/proc/self/mountinfo`.

### Native loaders

- **L22. macOS anti-downgrade check can read a different fat slice from the one dyld maps.** `INTEROP/_macos.py` 182-198, 201-209, 139. The version is read from the first fat entry whose `cputype` is ARM64; `cpusubtype` is never read and the fat header is unsigned. A fat file labelling the current slice `arm64e` and an old signed slice `arm64/ALL` passes the 0.9.4 check while dyld maps the old one. Parser half reproduced; whether `SecStaticCodeCheckValidity` accepts such a file is unverified. Fix: read the version from the mapped image after load (`LC_ID_DYLIB` at `dladdr`’s `dli_fbase`), or refuse fat files with more than one ARM64 entry and check `cpusubtype`.
- **L23. Windows revocation pass refuses only `CERT_E_REVOKED`.** `INTEROP/_windows.py` 264-273; `_win32.py` 400-422. `CRYPT_E_REVOKED` (0x80092010) and `TRUST_E_EXPLICIT_DISTRUST` (0x800B0111) are treated as “couldn’t check”. Plausible; WinVerifyTrust was not run. Fix: refuse on all three codes.

### Certificates

- **L24. RSA PKCS#1 v1.5 decryption on store keys is a padding oracle for callers.** `P/hkdfguard-options-certificate/src/hkdfguard/options/certificate/_loaded.py` 263-272; `_windows_store.py` 273-282; `_macos_keychain.py` 333 and 354-357. The store paths raise `CertificateError` with the NCrypt status or CFError text on bad padding. A service that decrypts attacker-supplied blobs and reveals success or failure gives a Bleichenbacher oracle on a non-exportable key. Confirmed by reading only. Fix: document PKCS1v15 decrypt as legacy, or collapse failures to a uniform result, and steer callers to OAEP.

### Scripts and release

- **L25. Provisioning scripts act on paths a lower-privileged account may control.** `scripts/provision-linux-test-key.sh` 156-157, 220-223, 314-317: run as root, it `chgrp`s and shreds `${KEY_DIR}/<service>.tpmauth` without checking for symlinks or the directory’s owner and mode. Exploitable only if `/var/lib/hkdfguard/tpm` is group-writable, which was not checked. `scripts/provision-windows-test-key.ps1` 245-263: `Remove-TreeWithoutFollowingLinks` checks attributes, then deletes by path, so the test account can swap in a junction; this matters only when `-TestAccount` is not the admin. Plausible, neither run. Fix: assert `KEY_DIR` is root-owned with no group or other write, refuse symlinks, use `chgrp -h`; on Windows remove the test account’s ACE before deleting.
- **L26. The release build may restore a shared uv cache.** `.github/workflows/release.yml` 32 uses `astral-sh/setup-uv` without `enable-cache: false` in the job that builds the attested artifacts. A cache written by a main-branch run could carry a tampered, already-unpacked build backend that `--require-hashes` does not re-hash. The default for v10.3.0 is unverified. Fix: set `enable-cache: false` in the release `build` job.

## Informational items

None of these has an attacker path on its own. Most are hardening gaps or statements to correct.

### Cryptographic core

- **Managed decrypt writes plaintext into the caller’s buffer before the tag check.** `P/hkdfguard-cryptoprovider-managed/src/hkdfguard/cryptoprovider/managed/_session.py` 234-238. `decrypt_into` leaves bytes in `result` on `InvalidTag`; the wrapper zeroes them only in `except InvalidTag`. Any other exception would leave them. Fix: decrypt into a private scratch buffer, or zero in `except BaseException`.
- **One AAD namespace, no key-version authentication, no freshness.** Configuration keys, file-per-secret names and JSON members all use `"HkdfGuard.EncryptedConfiguration:" + UPPER(name)`. The `v<n>` label only selects the key, and an older ciphertext for the same name under a still-registered key is accepted. This is inherent to the shared wire format; any change needs all three ports.
- **Failure modes are distinguishable.** `EncryptedFormatError`, `KeyNotFoundError("No key is registered for version N")`, `ValueError("Result buffer too small.")` and `AuthenticationTagMismatchError` differ, so an observer learns which key versions are registered. It is not a decryption oracle.
- **The DEK passes through an immutable `bytes` at generation.** `_pipeline.py` 108 and `_in_memory.py` 100 in the managed provider use `bytearray(os.urandom(KEY_LENGTH))`. No residue was found in a memory scan. Fix: fill the `bytearray` directly.
- **`write_dek_async` assumes the transport copies.** `_pipeline.py` 186-219 zeroes the buffer right after `drain()`. A third-party event loop that queues the caller’s `bytearray` by reference would send zeros. Not reproduced.
- **`DefaultFormatProvider._segments`** (`P/hkdfguard-dataencryptionkey/src/hkdfguard/dataencryptionkey/_format.py` 132-151) raises a plain `ValueError` from `int()` on a very long version field if `max_encrypted_length` is raised above about 4,300. Bound the digit count before `int()`.
- **`DataEncryptionKey.encrypt(..., aad=b"")`** defaults to no binding. Protectors and caches always pass an AAD.
- **`algorithm` is truncated to 32 bits by ctypes.** `INTEROP/_binding.py` 38-41 and `_api.py` 110-120 (`INTEROP/` as defined above). `2**32 + 1` reaches native code as 1. Range-check it.

### Trusted files and caches

- **POSIX docstring overclaims.** `TrustedFile.open_trusted` (`P/hkdfguard-securefile/src/hkdfguard/securefile/_trusted_file.py` 132-133) says no one can open the file for writing while it is open. That is true only on Windows.
- **A trailing slash is accepted.** `/x/file/` passes as the regular file (`_unix.py` 96-97). Harmless.
- **Readable keys are not flagged.** `TrustedFile` checks who can write, not who can read, so a world-readable plaintext key loads silently under `AllowUnprotectedPrivateKey`.
- **`NEVER_TRUSTED` omits some broad SIDs.** `_windows.py` 76-100 lacks `S-1-5-64-10`, `S-1-18-1`, `S-1-5-80-0` and `S-1-5-13`. It matters only if an operator lists one.
- **`GUARDED_RIGHTS` omits `FILE_WRITE_ATTRIBUTES` (0x0100).** `INTEROP/_windows.py` 76. Default ACLs never grant that bare right. Add it.
- **A Windows reader can block the library.** Any user with read access can hold the secrets file open with share mode 0. Inherent to Windows sharing.
- **`JsonReader(json, length)` does not validate `length`.** `P/hkdfguard-abstractions/src/hkdfguard/abstractions/_json_reader.py` 68 raises `IndexError` for a too-large value. Internal callers pass correct lengths.
- **Resolved values are cached per case spelling.** `RESOLVER/_resolving_collection.py` 383-392. `invalidate("conn")` leaves the `Conn` copy holding the old secret after a rotation.
- **`ConfigurationKeyError` cannot be unpickled.** `RESOLVER/_errors.py` 34-47. Add `__reduce__`.

### Remote stores and pipeline

- **Partial sets are deliverable.** `P/hkdfguard-pipeline/src/hkdfguard/pipeline/_writer.py` 468-475: after a pull that raised `KeyNotFoundError`, the found secrets can still be written. Lines 240-241: the per-file loop has no rollback, so a mid-run failure leaves a mix of releases. Consider a strict mode and a write-to-sibling-then-rename.
- **Azure option and response checks are narrow.** `P/hkdfguard-pipeline-azurekeyvault/src/hkdfguard/pipeline/azurekeyvault/_writer.py` 165-183 and the cache’s `_cache.py` 148-175. `_REFUSED_OPTIONS` does not cover `verify_challenge_resource` or `connection_verify`; with the former set to `False`, a hostile `vault_url` received the Key Vault bearer token. Only the name segment of the response `id` is compared, `attributes.exp`, `nbf` and `enabled` are ignored, and `vault_url` is not checked for path or query.
- **Endpoints follow the environment.** The AWS writer’s own client (`P/hkdfguard-pipeline-awssecretsmanager/.../_writer.py` 113) honours `AWS_ENDPOINT_URL`, the profile’s `endpoint_url` including `http://`, and `AWS_CA_BUNDLE`. The Google writer takes any `api_endpoint`.
- **`RemoteSecretCache` has no freshness or negative caching.** `P/hkdfguard-cache/src/hkdfguard/cache/_remote_secret_cache.py` 225-236. After a rotation, `S#username` can be new while `S#password` is old, and a missing name costs one remote call per lookup. Documented behaviour.

### Vault client robustness

- **Memory amplification:** `VaultClient` builds a full `JsonValue` tree from bodies up to 32 MiB (`VAULT/_client.py` 199).
- **Wrong exception type:** `JsonValue.read_object()` and `as_decimal()` (`VAULT/_json.py` 242-245, 405-408) raise `decimal.InvalidOperation` on a huge exponent, where `VaultJsonError` is expected.
- **Retries:** the single-use guard is an exact path match (`_client.py` 155-156, 715), so `sys/wrapping/unwrap/` or a namespace-prefixed path is retried. Non-idempotent POSTs are replayed on 5xx or connection loss.
- **Redirects** ignore the port for the address’s own host (`_client.py` 702).

### Certificates and options

- **Empty enum strings fall back to defaults** (`StoreLocation: ""` becomes LocalMachine) in the certificate `_options.py` 303-304 and 327. The direction is safe.
- **No fallback after a key-open failure** (`_loader.py` 273-278): a store certificate planted with a dangling key is a denial of service for someone who can already write the store.
- **No silent flag on macOS key use**, so a keychain ACL prompt could block a service. Not verified.
- **Keyless server contexts leave `verify_mode` at `CERT_NONE`.** A caller building an mTLS server must set `CERT_REQUIRED`. Worth a docstring line.
- **`HkdfGuardOptions` accepts relative key-file paths**, resolved against the working directory by `KeyRingBuilder`.

### Release and scripts

- **“Tag must be on main” is enforced only by the tagged commit’s own workflow** (`.github/workflows/release.yml` 34-41). The real control is a tag ruleset and environment protection in repository settings, which were not visible.
- **`check-dist.py` does not check** that a wheel installs only files under its own subpackage, sdist contents beyond the licence (sdists ship `tests/`, including encrypted test keys), sibling version pins, or reproducibility.
- **`NativeSessionMemory.reserve`** always passes both “disable hard limit” flags, so it would clear a pre-existing hard working-set limit.

## Checked and found sound

These areas were examined and held. They are listed so that fixes elsewhere do not disturb them and so later reviews can skip them.

- **Wire format and AEAD:** version swaps, name swaps, cross-algorithm swaps, truncation and non-canonical base64 are all rejected. Key selection is by exact version with no fallback. Nonces are 12 random bytes per encryption with a per-key budget. All randomness is `os.urandom`.
- **Buffers:** plaintext and keys are held in `bytearray`s and zeroed on every traced path, including failures. Immutable `bytes` plaintext is refused. Buffer-too-small paths write nothing.
- **Linux native loader:** every path component must be root-owned with no group or other write, `LD_*` splitting matches glibc, the library is opened by absolute resolved path, and dependencies are verified after load.
- **Windows native loader:** `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_SYSTEM32` and an absolute path, reparse-point, owner and DACL checks on every component, and the signer’s root hash, subject and EKUs pinned.
- **ctypes surface:** every function has `argtypes` and `restype`, lengths are bounded to int32, and non-OK native statuses fail closed.
- **POSIX `TrustedFile` walk:** starts at `/`, checks every component, re-walks symlink targets, refuses FIFOs and devices before opening, and bounds the read.
- **Secret and file names:** restricted to `[A-Za-z0-9._-]`, so no traversal in files or tar entries. `/` and `#` to `__` collisions and case-only duplicates are refused within one writer run.
- **JSON:** the reader diverged from Python’s `json` in a 400,000-case differential fuzz only by being stricter. Depth is capped at 64 without recursion. Duplicate keys are refused, including escaped ones. The JSON secrets file loads all-or-nothing.
- **Vault transport:** tokens are held protected and never placed in URLs, logs, exceptions or reprs. Custom roots replace the system store, empty trust is refused, TLS 1.2 is the minimum, and no proxy environment variables are honoured. The cache and writer issue only `GET` and never follow redirects. Header values are validated before they reach the stdlib.
- **Cloud stores:** with SDK debug logging on, AWS and Azure secret values never appeared. The AWS `Name` echo is compared exactly and `SecretBinary` is refused. The Google CRC32C check is correct and a missing checksum is refused.
- **Certificates:** passwords are referenced by secret name and decrypted into zeroed buffers. A PKCS#12 MAC is verified with `hmac.compare_digest` before decryption, RC2 and RC4 are refused, and KDF iterations are bounded. The in-process key is re-encrypted and its temp file is 0600 in a 0700 directory. Subject matching is whole-DN, never substring.
- **Resolver defaults:** no fallback-default syntax exists, so a store outage cannot become a known credential. Cycles, depth and output size are bounded.
- **Library logging:** log messages, span attributes and metric attributes carry operation names, versions and lengths. Names appear only under sensitive logging, apart from L17.
- **CI and release:** no `pull_request_target`, no untrusted input in `run:`, all six actions pinned to full SHAs that match their upstream tags, PyPI publishing through OIDC trusted publishing, and the build backend hash-pinned.
- **Git history:** no real private keys or tokens in any of the 101 commits on any ref.

## Not covered

These need a separate check before the review can be called complete.

- [ ] **Native library and its C ABI.** Neither the library nor a header is in this repository, so the `int` length types in the ctypes signatures, the hardening calls and the memory locking were not verified.
- [ ] **tpm2-tss transport module on Linux.** It is loaded by name at the first TPM call. Whether a TCTI environment variable or config can name an arbitrary module path was not checked.
- [ ] **Windows and macOS runtime behaviour.** M6, L10, L19, L22, L23, L24 and the Windows half of L25 rest on reading. Run them on those platforms.
- [ ] **Real services.** Nothing was tested against a real Vault, real cloud stores, real `tpm2` or `pkcs11` providers, or an on-path TLS setup. Google’s gRPC path was read only.
- [ ] **Dependency vulnerabilities.** Run `pip-audit` or `uv audit` against `uv.lock`, and check the lower bounds in each `pyproject.toml`.
- [ ] **Repository and PyPI settings.** Confirm a tag ruleset for `v*`, required reviewers on the `pypi` and `github-release` environments, and the trusted-publisher configuration.
- [ ] **PyPI name ownership** for all 23 distribution names (see M4).
- [ ] **Test suites.** The repository’s own tests were not run during the review. Run them on Python 3.12 after each fix.
- [ ] **.NET and Java ports.** Cross-language parser and format differentials were not checked.
- [ ] **Generated Vault client.** About 7,000 lines under `_generated/` were sampled by pattern, not read in full.
