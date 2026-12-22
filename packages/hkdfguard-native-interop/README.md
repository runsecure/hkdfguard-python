# hkdfguard-native-interop

The verified ctypes layer over the platform's native HkdfGuard library: its functions, loaders, status codes and process hardening.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-native-interop
```

```python
from hkdfguard.native.interop import HkdfGuardNative, NativeProcessHardening, NativeStatus, describe_status
```

**The native HkdfGuard library is not part of this package.** It is installed separately, and is loaded
only from its verified install location (see the repository README, "Native access").

The library is loaded on first use, only after its location, signature and dependencies pass this
platform's checks: `%ProgramFiles%\HkdfGuard\v1` on Windows, the `libhkdfguard1` package's directory on
Linux, `/Library/Application Support/HkdfGuard/v1` or `~/.hkdfguard/v1` on Apple silicon Macs.
`HkdfGuardNative` calls the library's functions (each returns its status; an argument the library
would refuse is refused first), and `capabilities()` says which function groups it exports.
`NativeStatus` lists every status the library returns, number for number with its header, and
`describe_status` says what each means on this platform. `NativeProcessHardening.apply` opts the whole
process into the library's hardening (no crash dumps of its memory, no debugger attach by the same
user).

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
