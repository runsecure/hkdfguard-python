# hkdfguard-native

The native HkdfGuard runtime: key files and native ephemeral keys held in the native library's protected memory, and protected certificate passwords.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-native
```

```python
from hkdfguard.native import NativeCryptoProviderFactory, NativeSecretSource
```

**The native HkdfGuard library is not part of this package.** It is installed separately (0.9.4 or
later), and is loaded only from its verified install location (see the repository README, "Native
access").

`NativeCryptoProviderFactory` is the crypto provider factory a key ring uses on a host with the
native library. It opens each key file in the library's protected memory, and creates native
ephemeral keys: DEKs the library generates and wraps under the service's KEK, of which this process
keeps only the wrapped payload. Managed ephemeral keys come from `hkdfguard-cryptoprovider-managed`.
Only the native library reads a key file: Python hands it the path and never opens, stats or checks
the file. Each key is opened with a probe that runs every check a first call would, so a bad key
fails when the ring is built, not at its first encrypt.

On Windows the library locks each open key's memory into RAM - 28 KiB per key file or native
ephemeral key - and Windows allows a process only about six such keys unless it raises its working
set. A process holding more than two or three at once calls
`hkdfguard.native.interop.NativeSessionMemory.reserve(sessions)` once at startup, before building a
ring; otherwise the key past what fits fails with status -118. See the repository README, "Locked
session memory on Windows".

`NativeSecretSource` is a `ProtectedReadOnlyCache` over protected-secret files: certificate passwords
`hkdfguard protect` wrapped under a service's KEK and bound to a secret name, for
`CertificateOptionsLoader` (`hkdfguard-options-certificate`). It is Linux only; on macOS and Windows a
certificate comes from the keychain or the certificate store, which need no password, and the source
refuses to be constructed.

```sh
printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
    -sid tls-pfx-password --secret-stdin \
    -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
```

```python
from hkdfguard.native import NativeSecretSource
from hkdfguard.options.certificate import CertificateOptionsLoader

passwords = NativeSecretSource("com.company.orders", {
    "tls-pfx-password": "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret",
})
loader = CertificateOptionsLoader(passwords)
```

- **Names.** A secret name is 1-64 lowercase ASCII letters, digits, `.`, `_` and `-`, exactly as
  given to `hkdfguard protect -sid`: the library binds it into the password's wrapping key, so
  uppercase is refused rather than folded. Lookups ignore ASCII case, as every
  `ProtectedReadOnlyCache`'s do; a name not in the map is missing (`decrypt` returns 0).
- **Files.** Each path must be fully qualified, and the file must lie beneath one of the native
  policy's key file roots; only the library reads it, with its ownership and permission checks.
- **Reading.** Nothing is cached: each `decrypt` reads the file and unwraps the password again, so
  one protected again is picked up at the next load. The password's bytes are written as they were
  protected, undecoded, from a buffer zeroed as soon as they are copied out; `find_max_decrypted_length`
  is 256 (the longest secret the library protects) without reading the file.
- **Errors.** A missing file raises `FileNotFoundError`; an unreadable or untrusted one, or one
  outside the key file roots, `PermissionError`; one that isn't a protected-secret file,
  `InvalidKeyFileError`; a wrong service or secret name, or an altered file, `CryptographicError`.

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
