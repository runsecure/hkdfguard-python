# hkdfguard-cryptoprovider-managed

In-memory AES-256-GCM and ChaCha20-Poly1305 crypto providers for ephemeral keys and the pipeline, with a per-key encryption budget.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-cryptoprovider-managed
```

```python
from hkdfguard.cryptoprovider.managed import InMemoryCryptoProvider, ManagedCryptoProviderFactory, PipelineDataProtector
```

`ManagedCryptoProviderFactory` makes a key ring's managed ephemeral keys: each an
`InMemoryCryptoProvider` holding a random 32-byte DEK in this process's memory, for one algorithm,
counted against its encryption budget. It can't open a key file or make a native ephemeral key: those
need the native library (`PlatformNotSupportedError`). Values are the shared value form, canonical
base64 of `nonce || ciphertext || tag`, so they decrypt with every port.

`PipelineDataProtector(format_provider, key_version, algorithm)` is a deployment pipeline's key: it
generates a DEK in memory, encrypts each secret under it bound to its name, and hands the DEK over
only through `write_dek`, `write_dek_async` or `get_key_as_base64`, to `hkdfguard wrap --dek-stdin`
on the host or `hkdfguard seal-dek --dek-stdin` for signed delivery. No public API accepts a DEK,
so no two pipeline runs share one; the DEK is never to be written to a secret store, a pipeline
variable, an artifact, a cache or a log. For ChaCha20-Poly1305 it hands over the DEK itself, never
the subkey it derives, which the host derives in turn. The host registers the key file at
`key_version` with the same `algorithm`. See
[Deliver a DEK from a pipeline to a host](https://github.com/runsecure/hkdfguard-python/blob/main/docs/how-to/deliver-a-dek.md).

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
