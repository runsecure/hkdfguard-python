# Remediation plan: security review of 2026-12-22

Plan for resolving the findings in [security-review-2026-12-22.md](../security-review-2026-12-22.md).
Finding IDs (M1-M6, L1-L26) refer to that document; "info" means one of its informational items.

## How the findings are grouped

Findings are grouped by the code they touch and by what is needed to fix them: a Linux container, a
Mac, a Windows host, a release setting, or a decision shared with the .NET and Java ports. Each group
is meant to land as one change. Groups are listed in the order to resolve them.

Spot-checked against the code before planning (2026-12-22, commit `17a9ef7`): L3, L15, L20, M5, M6
and the M4 dependency lists match the review. L20 is in the other-case guard ported from .NET
`6d6fdbe`, and .NET has the same bound (`SecretJsonBody.cs` line 215).

| # | Group | Findings | Needs | Why this position |
|---|---|---|---|---|
| 1 | Quick fixes | L3, L20, L15, L16, L23, L26; info: `GUARDED_RIGHTS`, `algorithm` range check, managed decrypt scratch buffer, DEK generated straight into a `bytearray`, version digit bound | Code and a test each | Each is a few lines with a clear test. L20 is in code that has just landed, and L26 must be fixed before the next tag. |
| 2 | Release and packaging | M4; info: `check-dist.py` gaps, tag on main | `pyproject.toml` and `check-dist.py` changes; repository settings; PyPI accounts | A published version can't be replaced, and the 23 names must be registered before the first public release. |
| 3 | Vault generator and reprs | M2, M3 | Generator change, then regenerate the client | M2 is code injection into every consumer, and M3 leaks credentials and KV plaintext into logs. Both are fixed in the generator, so they land together. |
| 4 | Certificates | M1, L1, L2, L24; info: keyless `verify_mode`, readable plain keys, empty enum strings, OID arc size | Code, fuzz regressions; Linux container | M1 is the most expensive medium finding to exploit against. L1 and L2 are claims the README makes that the code doesn't keep. |
| 5 | Trusted files | M5, L10, L21; info: `open_trusted` docstring, trailing slash, `NEVER_TRUSTED` SIDs | Linux container with ACL support; Windows host for L10 | `TrustedFile` now guards the Vault TLS files, secrets files and certificates, so a gap here weakens every one of them. |
| 6 | Native loaders | M6, L9, L22; info: `NativeSessionMemory.reserve` flags | A Mac for M6 and L22; Linux for L9 | Defence in depth around the code that sees every DEK. M6 and L22 can only be checked on a Mac. |
| 7 | Vault client transport | L4, L5, L13, L14; info: retries, redirect port, `decimal.InvalidOperation`, body size | Code; local hostile-server tests | Robustness against a hostile Vault or proxy. L5 makes secrets silently missing. |
| 8 | Remote stores and logging | L8, L17; info: Azure `verify_challenge_resource` and `connection_verify`, endpoints from the environment | Code | The one path where a plaintext value becomes a `str` (L8), and the Azure option that sent the bearer token to a hostile URL. |
| 9 | Pipeline delivery | L7, L18, L19; info: partial sets, `write_dek_async` | Code; Windows host for L19's effects | A truncated delivery reported as complete (L7) and an unchecked output folder (L18). |
| 10 | Configuration resolver | L11, L12; info: per-case cache, unpickling | Code and docs | Opt-in features (nested expansion, async lookups). The default settings are not affected. |
| 11 | Format decisions shared with .NET and Java | L6; info: one AAD namespace, key version not authenticated, no freshness | A decision across all three ports | Any change to the AAD changes the wire format. Correct the docstrings now; decide the format change together. |
| 12 | Scripts | L25 | Linux as root; Windows with a non-admin test account | Test provisioning only, and only exploitable with a misconfigured folder. |
| 13 | Coverage gaps | The review's "Not covered" list | Each item's own environment | Checks rather than fixes, run alongside the groups above. |

## Group 1. Quick fixes

**Findings:** L3, L20, L15, L16, L23, L26, and these informational items: `GUARDED_RIGHTS` is missing
`FILE_WRITE_ATTRIBUTES`, `algorithm` is truncated by ctypes, managed decrypt leaves plaintext on a
non-`InvalidTag` error, the DEK goes through `bytes` at generation, and an unbounded version digit
count reaches `int()`.

**Why together.** Each is a few lines with an obvious test, and none needs a decision. Each can be its
own commit if that reads better.

**Status (2026-12-22): done, uncommitted.** Every item has a test that fails without its fix, except
L23 and `GUARDED_RIGHTS`, whose Windows-only tests didn't run here (their rule is tested everywhere),
and L26, a workflow setting. Beyond the review: `parse_address` now refuses an `@` anywhere in the
address (`https://admin:12/34@host` read as host `admin`, port 12), and the random key falls back to
`os.urandom` where `/dev/urandom` can't be opened. Still to do in .NET: L20's bound in
`SecretJsonBody`.

**Notes.**

- **L3.** `_enter` must also refuse when `_closed` is set. Test: close with a call in flight, then a
  new call raises `ObjectClosedError`.
- **L20.** Compare the unescaped length, or bound by `6 * len` since `\uXXXX` is 6 bytes per
  character. Test: a `secretString` property written entirely as escapes is refused. Fix .NET's
  `SecretJsonBody` too.
- **L15.** Always pass an explicit port, and bracket IPv6 hosts. Tests: `http://[::1]` and
  `http://[::ffff:7f00:1]/` connect to the address that was validated.
- **L16.** If the raw address contains `@` anywhere, quote none of it.
- **L23.** Add `CRYPT_E_REVOKED` and `TRUST_E_EXPLICIT_DISTRUST` to the refusal set. This is testable
  through the policy function; the real `WinVerifyTrust` result needs Windows (group 13).
- **L26.** `enable-cache: false` on `setup-uv` in the release `build` job.

## Group 2. Release and packaging

**Findings:** M4, and the `check-dist.py` and tag-on-main informational items.

**Order inside the group.**

1. Pin every sibling dependency to the release (`== X.Y.Z`) in each `pyproject.toml` and in the
   metapackage. `scripts/check-dist.py` then requires every sibling `Requires-Dist` to name the
   build's version.
2. Extend `check-dist.py`: a wheel installs only files under its own subpackage, and the sdist's
   contents are what is intended (decide whether `tests/` and the encrypted test keys should ship).
3. Settings, outside the code: a tag ruleset for `v*`, required reviewers on the `pypi` and
   `github-release` environments, and the trusted-publisher configuration.
4. Register all 23 distribution names on PyPI before the first public release.

**Decision (2026-12-22): exact pins (`==`).**

**Status (2026-12-22): steps 1 and 2 done, uncommitted.** Every sibling dependency is pinned
`==0.9.4`, and `scripts/set-version.py X.Y.Z` sets the version and the pins together.
`check-dist.py` refuses a sibling not pinned to the build's version and a wheel installing anything
outside its own subpackage (checked against doctored wheels). Left: step 3's settings and step 4's PyPI names, which are outside the code.

**Decision (2026-12-22): sdists ship the source only.** Each component's sdist is restricted with
`only-include` to `src`, `pyproject.toml`, `README.md` and `LICENSE`; the metapackage's to its own
three files (its unanchored `include` patterns had taken every package's `pyproject.toml`, `README.md`
and `LICENSE`). `check-dist.py` refuses anything else, and a component sdist shipping another
distribution's subpackage. The previous build fails it on 171 counts; the new one passes.

## Group 3. Vault generator and reprs

**Findings:** M2, M3.

**Order inside the group.**

1. **M2.** Validate `info.version` against `^[0-9A-Za-z.+-]{1,32}$`, pass every path through `doc()`,
   and refuse path keys outside `^[/A-Za-z0-9_{}.\-]+$`. Add a test that generates from a spec with
   hostile strings in every field and checks the AST holds only the expected node types.
2. **M3.** Have the generator emit `repr=False` and a `__repr__` showing the class name and which
   fields are set, never their values. `JsonValue.__repr__` shows only the kind and size, and
   serialisation moves from `__str__` to an explicit method (check every caller of `str(json_value)`).
   `VaultResponse` gets `field(repr=False)` on `data`, `auth` and `wrap_info`.
3. Regenerate, and review the diff by pattern: it should change only the dataclass decorators and add
   `__repr__` methods.

**Cross-port.** .NET's generated models are plain classes, so their default `ToString` is the type
name. Check Java's.

**Status (2026-12-22): done, uncommitted.** The repr is one `VaultModel.__repr__` (the fields set,
never their values) that the generator's `repr=False` leaves in place; regenerating changed only the
77 dataclass decorators. `JsonValue`'s JSON text moved to `to_json_text()`: `str()` and `repr()` give
its kind and size. The generator test builds a spec with hostile text in every field it accepts and
checks the generated syntax trees match a benign spec's once strings and names are set aside; that
passes on the old generator too, since those fields were already escaped, and guards them now. The
version and path refusals, `repr=False` and the repr tests fail on the old code.

## Group 4. Certificates

**Findings:** M1, L1, L2, L24, and these informational items: keyless server contexts leave
`verify_mode` at `CERT_NONE`, readable plain keys aren't flagged, empty enum strings fall back to
defaults, and a long OID arc escapes as `ValueError`.

**Order inside the group.**

1. **M1.** Parse each byte once: keep the children `_read` already parsed rather than re-parsing in
   `children()` and `octets()`. Add a per-file element budget shared like `IterationBudget`, check
   `sequence()`'s maximum while iterating, refuse constructed OCTET STRINGs nested more than 3 deep,
   and bound the OID arc size. Keep the review's two crafted inputs (about 1 MiB each) as regression
   tests with a time and memory ceiling, and fuzz `_pkcs12.decode` and `decrypt_pem_key`.
2. **L2.** Split `KeyUri` on `;`, `?` and `&`, and refuse `pin-value` anywhere, ignoring case. Never
   echo `KeyUri` in a message.
3. **L1.** Read a provider key file through `TrustedFile` with `file_trust`, require its PEM label
   (`TSS2 PRIVATE KEY`), and hand `ssl` the vetted bytes through the private temporary folder, as
   `chain.pem` is. Pass a password callback that fails, so OpenSSL never prompts on the TTY.
4. **L24, and the informational items.** Document PKCS #1 v1.5 decryption as legacy and steer callers
   to OAEP; add the `verify_mode` docstring line.

**Decision needed.** L1 suggests limiting `Provider` to `tpm2` and `pkcs11`. That refuses `default`
and `base`, which today load a plaintext key without `AllowUnprotectedPrivateKey`. Recommended: limit
it, matching .NET's documented providers. Check that .NET's validator does the same.

**Status (2026-12-22): done, uncommitted.** `Provider` is limited to `tpm2` and `pkcs11` (.NET's
validator still takes any name: worth matching there), and each takes only its own kind of key. M1:
`_read` keeps the children it parses, `children()` caches, and one `ElementBudget` of 10,000 elements
rides on `IterationBudget` across every read of a file, which also bounds `sequence()`, so it isn't
checked separately while iterating. The crafted files are regression tests with a 5-second and 32 MiB
ceiling: the flat one peaked at 214 MiB in 2.3 s on the old code; the nested one took 5-6 s here, not
the review's 242 s, so my reconstruction may differ from its proof of concept. Both are refused in
about 0.04 s now. Fuzzing `_pkcs12.decode` and `decrypt_pem_key` is not done: left for the auto-fuzz
pass. Empty enum strings are left as they are: they fall back to the defaults, as .NET's binder does,
and the review calls the direction safe. The new validator and provider tests fail on the old code;
the certificate tests pass on Linux in Docker as a non-root user.

L1 is kept as is. `ssl` loads the `default` provider beside `tpm2`, so without the label check a
plaintext key at a tpm2 `KeyUri` would still load. `AllowUnprotectedPrivateKey` is reworded from
development-only to the setting for a key a container's orchestrator mounts, and the validator's
message too.

## Group 5. Trusted files

**Raised in group 4: container secret mounts.** `TrustedFile` follows a Kubernetes-style secret
volume's root-owned `..data` links and accepts the key under a `0755` mount folder. It refuses one
under a `1777` folder ("writable by every user"); both were checked in Docker. If kubelet mounts secret
volumes `1777`, as I recall but haven't confirmed, every Kubernetes secret is refused. Decide whether
a sticky folder owned by a trusted user may hold a key whose own entry a trusted user owns: the sticky
bit stops others from renaming or removing that entry. Confirm the real mount mode on a cluster first.

**Findings:** M5, L10, L21, and these informational items: the `open_trusted` docstring, a trailing
slash, and `NEVER_TRUSTED`'s missing SIDs.

**Order inside the group.**

1. **M5.** On Linux, read `system.posix_acl_access` with `os.getxattr` for every component that isn't
   a symbolic link. Apply the macOS rule to each `ACL_USER` and `ACL_GROUP` entry that grants write,
   masked by `ACL_MASK`: refuse a grant to anyone but root, a trusted user or a trusted group. Then
   `fstat` the opened file and compare device, inode, owner and mode with the checked status, which
   closes the race between the check and the open. Tests run in Docker with real `setfacl` entries on
   a file and on a folder, as the macOS ACL tests do.
2. **L10.** Check the path's form on the `GetFullPathNameW` result before expanding short names. Walk
   the ancestors before opening, and open with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Run
   the path-form check before the constructor probes in `FilePerSecretCache` and
   `JsonSecretsFileCache`, or drop those probes.
3. **L21, and the informational items.** Document that POSIX trust relies on what the filesystem
   reports and that NFSv4 ACLs aren't visible, or refuse network and FUSE mounts using
   `/proc/self/mountinfo`. Correct the `open_trusted` docstring for POSIX.

**Decisions needed.**

- M5: evaluate ACL entries (recommended: it matches macOS and accepts a harmless ACL), or refuse any
  component with an extended ACL (simpler, but it refuses legitimate setups).
- L21: document, or refuse network filesystems. Refusing them may break deployments that keep
  secrets on NFS.
- `NEVER_TRUSTED`: add `S-1-5-64-10`, `S-1-18-1`, `S-1-5-80-0` and `S-1-5-13`. This only refuses an
  operator who names one of them.

**Cross-port.** .NET's `TrustedFile` probably has the same Linux ACL gap: check it.

**Status (2026-12-22): done, uncommitted.** Decisions taken: M5 evaluates ACL entries; L21 is
documented, not refused; the four SIDs are added; sticky folders are unchanged until a cluster's
secret-mount mode is confirmed. .NET has no `posix_acl` read either: the same gap is there.

- M5: `_linux_acl.py` parses `system.posix_acl_access` (named entries after the mask; an unknown
  version, tag or length grants an unknown principal, never trusted). `_open_unix` matches `fstat` to
  the checked status (device, inode, owner, group, mode, regular file) and opens with `O_NONBLOCK`,
  restored after the match. In Docker the ACL and swap tests fail on the old code, and its FIFO case
  hung the old read.
- A trailing slash (or `/.`) after a file is now `FileNotFoundError`, as the kernel's `ENOTDIR`.
- L10: `absolute_path` (string work only), the form check, then `expand_short_names`; the folder walk
  moved before `CreateFileW`, which now passes the SQOS flags. `FILE_FLAG_OPEN_REPARSE_POINT` and a
  `GetFileType` check were not added: the final-path check already refuses a redirected open, and a
  pipe needs a device path the form check refuses. Tested with the Win32 calls faked; **not run on
  Windows**.
- `open_trusted`'s docstring no longer claims POSIX write exclusion.

## Group 6. Native loaders

**Findings:** M6, L9, L22, and the `NativeSessionMemory.reserve` informational item.

**Order inside the group.**

1. **L9** (Linux). Treat an unreadable `/proc/self/environ` as a refusal, or read it once at import.
   Test: the `None` case is refused.
2. **M6** (macOS). Call `refuse_shadowing` first, before anything loads a library. Refuse
   `DYLD_LIBRARY_PATH` and the `DYLD_FALLBACK_*` variables, or check every directory in them as
   `verify_location` does. After loading, walk `_dyld_image_count` and `_dyld_get_image_name` and
   require each image to be in the shared cache or a trusted path. Correct the README's claim that
   dependencies are checked.
3. **L22** (macOS). Refuse a fat file with more than one ARM64 entry, and check `cpusubtype`. Or read
   the version from the mapped image after loading.
4. `NativeSessionMemory.reserve`: pass the "disable hard limit" flags only when asked to.

**Cross-port.** .NET's macOS loader shares M6 and L22's design: fix both together.

**Status (2026-12-22): done, uncommitted.** Decisions taken: refuse every `DYLD_*` variable but
`DYLD_PRINT_*`, rather than check their folders; and for L22, read the version and dependencies again
from the image dyld mapped, with a fat file holding more than one arm64 slice refused beforehand.

- L9: `require_initial_environment` refuses `None`; `/proc/self/environ` is also read at import and
  used when the live read fails. In Docker, a child made non-dumpable after import keeps the import
  copy, and one made non-dumpable first gets `None`.
- M6: `refuse_dyld_variables(os.environ)` runs right after the platform check, before the signature
  check loads CoreFoundation and Security. Rather than diffing dyld's image list around `dlopen`, which
  another thread's imports would disturb, the library's own `LC_LOAD_*` commands are read: each must be
  absolute and in the shared cache (`_dyld_shared_cache_contains_path`) before loading, and present in
  `_dyld_get_image_name`'s list after. The installed 0.9.4 library has 15 such dependencies, all in
  the cache; it loads, and `DYLD_FALLBACK_LIBRARY_PATH=/tmp` refuses it.
- L22: `dylib_image` refuses a fat file with more than one arm64 slice. After loading,
  `verify_mapped_image` parses the header and load commands from memory at `dli_fbase` and requires
  them to equal the file's. A library refused there has already run its initializers, as with
  `verify_unchanged`.
- `NativeSessionMemory.reserve` passes back the kind of each limit `GetProcessWorkingSetSizeEx`
  reported (soft where it reported neither). Tested against the fake kernel32; not run on Windows.

## Group 7. Vault client transport

**Findings:** L4, L5, L13, L14, and these informational items: retries, the redirect port,
`decimal.InvalidOperation`, and building a whole `JsonValue` from a 32 MiB body.

**Notes.**

- **L4.** A watchdog shuts the socket down at the deadline, and the deadline is checked after
  `getresponse()` and after each `readinto`, so a late success is refused. Test against the local
  slow server the review describes.
- **L5.** A 404 means "missing" only with Vault's error shape (an empty `errors` array) or KV v2's
  `data.metadata`. Anything else raises `VaultRequestError`. This is in the cache and pipeline
  packages.
- **L13.** Move the "certificate isn't verified" warning into `VaultConnector.__init__`, and include
  `check_hostname=False`.
- **L14.** Cap the error entries used in messages (for example 8 entries of 512 characters), replace
  control characters, and keep the full list on `.errors`.
- **Retries.** Match the single-use paths after normalising them (trailing slash, namespace prefix),
  and don't replay a non-idempotent POST.

**Status: done.** L4: `Abandon.expire_at` shuts the socket in flight down at the deadline (a
`threading.Timer` per request, tracking the connection while it connects so a slow TLS handshake is
cut off too); `exchange`, `DeadlineBody` and the client refuse headers or reads that finish late.
L5: `is_not_found` in `_errors.py`. L13: the warning is in `VaultConnector.__init__` (cache passes
its logger; the writer uses the integration logger). L14: `describe_status` caps 8 x 512 and escapes
Cc/Cf/Zl/Zp. Retries: `is_single_use` normalises paths; POSTs are held to the single-use rule unless
`VaultRetryOptions.replay_writes`. Redirects: own host only on own port. `JsonBudget` (1,000,000
values) and `_decimal`. Cross-port: .NET and Java need the same deadline, 404-shape, warning, error
cap, retry and redirect changes.

## Group 8. Remote stores and logging

**Findings:** L8, L17, and these informational items: Azure's `verify_challenge_resource` and
`connection_verify`, and endpoints taken from the environment.

**Notes.**

- **L8.** On a capturing request, blank a top-level `value` whatever the status. This is in both
  Azure `_capture.py` copies.
- **L17.** Drop the name from `ValueError` messages, or format it with `!r`. This includes the
  "answered a request for secret" errors added from .NET `6d6fdbe`, which interpolate a name the
  store supplied.
- **Azure options.** Add `verify_challenge_resource` and `connection_verify` to `_REFUSED_OPTIONS`.
  The review saw a hostile `vault_url` receive the bearer token with the first one off, so treat it as
  a low finding, not informational. Also refuse a `vault_url` with a path or query.
- **Endpoints.** Document that the AWS writer honours `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE`, and the
  Google writer any `api_endpoint`. Consider refusing `http://`.

**Status: done.** L8: both Azure `_capture.py` copies blank a top-level `value` on every status
(`_redact_refusal`, a discarding receiver), and drop a body that isn't a JSON object. L17: `!r`, and
store-supplied names cut at 256 characters. Azure: `verify_challenge_resource` and
`connection_verify` refused; `check_vault_url` refuses non-https, a path, query, fragment or
credentials. Endpoints: the AWS writer's own client refuses a non-https endpoint; AWS and Google
READMEs say who chooses the endpoint. AWS error responses aren't redacted: botocore keeps only the
code and message of an error. Cross-port: .NET's Azure policy and options need the same.

## Group 9. Pipeline delivery

**Findings:** L7, L18, L19, and these informational items: partial sets and `write_dek_async`.

**Notes.**

- **L7.** Loop until every byte is written when `write` returns a count; raise on a short count that
  makes no progress. The same applies to `write_dek` in the managed provider. Fix the README examples
  to check the child's exit code.
- **L18.** Create the folder with an explicit mode. Refuse a folder that is a symbolic link or not
  owned by the current user, and write and rename with `dir_fd`.
- **L19.** Refuse names ending in `.` and the DOS device names, with or without an extension, in both
  the writer and `FilePerSecretCache.is_valid_name`. Refusing them on every platform keeps the rule the
  same everywhere. Check .NET's rule.
- **Partial sets (decision).** A strict mode that refuses to deliver a partial set, and a
  write-to-sibling-then-rename for the folder. Recommended: strict by default, to match "a set is
  delivered whole".

**Status: done.** L7: `write_all` (abstractions) continues a short write and raises `OSError` when
a write takes nothing; the stream methods and `write_dek` use it, and `drain_all` makes
`write_dek_async` wait for the transport's buffer to empty before zeroing. The README examples check
the exit code. L18: `_Folder` creates the folder 0o755, refuses a symbolic link or junction and, on
POSIX, an owner other than the user or root, and stages and renames with `dir_fd`. Partial sets:
strict by default, with `allow_partial=True` on every writer; every file is staged and fsynced before
any is renamed (a whole-folder swap would delete other runs' files in a shared folder). L19: the
writer and `is_valid_name` refuse a trailing `.` and the device names, on the stem before the first
`.`. Cross-port: .NET already has the L19 rule; L7, L18 and strict partial sets need porting.

## Group 10. Configuration resolver

**Findings:** L11, L12, and the per-case cache and unpickling informational items.

- **L11.** Add a security warning to the `max_resolution_depth` docstring and how-to. Consider
  allowing nested expansion only for providers marked as template-trusted (decision).
- **L12.** Decrypt each key from the source `_find_source_async` already found, rather than asking
  every source again synchronously.
- `invalidate` drops every case spelling of a name; `ConfigurationKeyError` gets `__reduce__`.

**Status: done.** L11: a security warning on `max_resolution_depth` (docstring) and in the how-to;
no trust marking on providers - the depth stays opt-in, as in .NET, and the collection resolves one
level. L12: both lookup paths find each key's holder once, and `_FoundValueProvider` reads each key
from that holder alone, so an async lookup asks no source synchronously. `invalidate` drops every
ASCII-case spelling from the resolved store and the plain-source map; `ConfigurationKeyError` has
`__reduce__`. Cross-port: .NET's collection reads every source as a template and resolves async
lookups as it likes; check its invalidate for the same case gap.

## Group 11. Format decisions shared with .NET and Java

**Findings:** L6, and these informational items: one AAD namespace, key version not authenticated,
no freshness.

- **Now:** correct the `FilePerSecretCache` docstring, which says each case spelling is
  authenticated separately. Decide whether the cache refuses a folder holding two files that differ
  only in case. Recommended: refuse it, since it changes no format.
- **Later, across the three ports:** whether the AAD should carry the exact name, the key version, or
  a namespace per use. Any of these is a format version step.

**Status: done (the "now" part).** Decision taken: refuse case twins. `FilePerSecretCache._load`,
after the trusted read, lists the folder and raises `PermissionError` when more than one entry equals
the name ignoring ASCII case; nothing is cached. Counting entries works on both kinds of filesystem:
one that ignores case lists one entry, perhaps spelled otherwise. A missing name lists nothing. The
docstring and READMEs now say the binding ignores case. The real-filesystem test runs only where the
folder is case-sensitive (Linux CI); a patched listing covers every platform. Cross-port: .NET's
`FilePerSecretCache` needs the same check. The format questions (exact name, key version or a
namespace in the AAD; freshness) stay open for a joint decision across .NET, Java and Python.

## Group 12. Scripts

**Findings:** L25.

- Linux: assert `KEY_DIR` is root-owned with no group or other write, refuse symbolic links, and use
  `chgrp -h`.
- Windows: remove the test account's ACE before deleting, so it can't swap in a junction.

**Status: done; the Windows half is untested.** Linux: `require_root_only` refuses `KEY_DIR` and
`KEY_FILE_ROOT` unless they and every folder above them are real folders, root-owned, with no group
or other write (checked before `--remove` acts too); `require_regular_or_absent` refuses a
`.tpmauth` or `.tpmkey` that is a link or not a regular file before `chgrp -h` or `shred`. Checked
in an Ubuntu 24.04 container (11 cases) and with shellcheck, which also found `in_group`'s
`grep -q` in a pipe under `pipefail` (a spurious "not in group"): it reads a here-string now.
Windows: `Lock-Entry` makes a folder Administrators' and writable by SYSTEM and Administrators
alone (`icacls /L`: owner, `/inheritance:r`, every other explicit entry removed); `-Remove` locks the
test folder, then `Remove-TreeWithoutFollowingLinks` locks each folder before listing it, so the
test account can't add a link anywhere it is deleting. It parses under PowerShell 7; it has not run on
Windows (group 13). Not covered: a handle the test account opened before the lock keeps its access.
Cross-port: .NET's two scripts are the same and need the same change.

## Group 13. Coverage gaps

Checks from the review's "Not covered" list, run alongside the groups above:

- [x] `pip-audit` (PyPI and OSV databases) against `uv.lock`'s 64 third-party pins, the workspace's
  own names left out: `docutils` 0.23 (CVE-2026-144963, CVE-2026-144966), reached only through
  `twine` in the `dist` group, rendering our own READMEs; the lock now has 0.23.2. The lowest
  version each `pyproject.toml` allows: `opentelemetry-api` 1.45.1 has CVE-2026-126360 (ReDoS in
  `traceparent` parsing, which this library never does on untrusted input); the bound is now
  `>=1.45.2`. Both re-audited clean. The suite passes on Python 3.12 against the lock, and on 3.12
  with every direct dependency at its lowest bound (`cryptography` 50.0.0, `botocore` 1.40.0,
  `azure-keyvault-secrets` 4.11.0, `google-cloud-secret-manager` 2.31.0): 3709 passed each. One test
  failed on 3.12 only (its `communicate()` flushed a closed stdin): the test is fixed.
- [ ] Repository and PyPI settings, and PyPI name ownership (group 2). Not checkable here (no `gh`).
- [ ] Windows runs of L10, L19, L23, L24 and L25's Windows half. Mac (this machine, with the native
  library installed): the macOS loader, native and version tests for M6 and L22 pass (95). L24's
  keychain test is opt-in (`HKDFGUARD_TEST_MACOS_KEYCHAIN=1`: it imports and deletes an identity in
  the login keychain) and hasn't been run.
- [x] TCTI. The native Linux library takes its TCTI only from the root-owned policy, limited to
  `device`, `tabrmd`, `mssim` and `swtpm`, and never from the environment (its `src/provider/tpm2.rs`
  and `src/policy.rs`). **But `hkdfguard-options-certificate` loads OpenSSL's `tpm2` or `pkcs11`
  provider in-process with no environment check**: `TPM2OPENSSL_TCTI` (a `/` path is dlopened),
  `PKCS11_PROVIDER_MODULE`, `OPENSSL_MODULES` and `OPENSSL_CONF` can each load any module, as
  `LD_PRELOAD` can, which the native loaders refuse. A new finding: see "Found by group 13".
- [x] The native C ABI: all nine bound functions match the Linux, Windows and macOS headers and
  exports (`int` lengths, `int` returns, cdecl, which is the only convention on x64 and ARM64), and
  each library validates its own arguments. `harden_process`'s flags weren't range-checked (ctypes
  keeps the low 32 bits): fixed as `algorithm` was. Memory locking is enforced by policy on all three;
  Windows ignores a failed `WerRegisterExcludedMemoryBlock` (the native library's to fix).
- [ ] Real services: Vault, the cloud stores, `tpm2` and `pkcs11` providers, an on-path TLS setup.
  Each integration test needs its service's credentials.
- [x] Cross-port (.NET, read at HEAD `6d6fdbe` and its uncommitted working tree): shared at HEAD and
  fixed in the working tree, uncommitted: M5, L3, L5, L6, L8, L17, the Azure options. Still shared:
  L18 and partial sets, M6's `DYLD_FALLBACK_*` and post-load dependency check, the resolver's
  `Invalidate` case gap. Not shared: L4, L7, L22. Possibly open: a custom Azure `Transport` that skips
  certificate checks (`connection_verify`'s counterpart). Java not checked.

**Found by group 13.** `hkdfguard-options-certificate` should refuse, before `OSSL_PROVIDER_load`,
`OPENSSL_MODULES`, `OPENSSL_ENGINES`, an `OPENSSL_CONF` or `PKCS11_PROVIDER_MODULE` that isn't
root-owned and writable by root alone, a `TPM2OPENSSL_TCTI` naming a module path, and run the
`LD_*` check the native loader does. Decide before fixing: refuse, or check ownership.

**Status: done.** Decision taken: allow root-owned locations. `TrustedFile.require_root_controlled`
(securefile) walks from `/` with only root trusted, for a file or a directory, and passes a missing
path only when every directory up to it is root's. `_provider_environment` (options-certificate)
checks, before each provider not yet loaded, the environment the process started with
(`/proc/self/environ`) and the current one: `OPENSSL_MODULES`, `OPENSSL_ENGINES`,
`OPENSSL_CONF_INCLUDE` (directories) and `OPENSSL_CONF` (a file) must be absolute and root's;
`PKCS11_PROVIDER_MODULE` and a `TPM2OPENSSL_TCTI` module part holding a `/` or `$` must be an absolute,
root-owned file, while a bare name is left to the linker's search; `LD_*` as the native loader checks
them; an entry with a control character is refused, since the path check quotes paths as they are.
Tested with a fake resolver everywhere, against real paths on macOS, and on Ubuntu 24.04 (Python
3.12, OpenSSL 3.0.13) as a non-root user. Not checked: a TCTI's configuration part (a device path or
host), which chooses which TPM answers, not what code runs. Cross-port: .NET loads providers through
`SafeEvpPKeyHandle.OpenKeyFromProvider` in-process too, so it needs the same check.

## Decisions to make before starting

| Group | Decision | Recommended |
|---|---|---|
| 2 | Exact sibling pins, or a range | Exact (`==`) |
| 2 | Whether sdists ship `tests/` and the encrypted test keys | Decide before the first public release |
| 4 | Limit `Provider` to `tpm2` and `pkcs11` | Yes |
| 5 | Evaluate Linux ACL entries, or refuse any extended ACL | Evaluate, as macOS does |
| 5 | Document or refuse network filesystems | Document |
| 9 | Strict delivery that refuses a partial set | Strict by default |
| 10 | Nested expansion only for template-trusted providers | Warning now; restrict if the option is used |
| 11 | Refuse a folder holding two files that differ only in case | Yes |
