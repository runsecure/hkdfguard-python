# hkdfguard-native

The native HkdfGuard runtime: key files and native ephemeral keys held in the native library's protected memory.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-native
```

```python
from hkdfguard.native import NativeCryptoProviderFactory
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

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
