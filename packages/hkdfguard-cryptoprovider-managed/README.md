# hkdfguard-cryptoprovider-managed

In-memory AES-256-GCM and ChaCha20-Poly1305 crypto providers for ephemeral keys, with a per-key encryption budget.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-cryptoprovider-managed
```

```python
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider, ManagedCryptoProviderFactory
```

`ManagedCryptoProviderFactory` makes a key ring's managed ephemeral keys: each an
`InMemoryCryptoProvider` holding a random 32-byte DEK in this process's memory, for one algorithm,
counted against its encryption budget. It can't open a key file or make a native ephemeral key: those
need the native library (`PlatformNotSupportedError`). Values are the shared value form, canonical
base64 of `nonce || ciphertext || tag`, so they decrypt with every port.

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
