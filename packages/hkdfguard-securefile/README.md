# hkdfguard-securefile

Reads a secrets file, a certificate or any other file only from where no untrusted account could have written or replaced it: the native library's location checks, in Python.

This is one distribution of [HkdfGuard for Python](https://github.com/runsecure/hkdfguard-python), the
Python port of hkdfguard-dotnet and hkdfguard-java: values encrypted by any of the three decrypt with
the others. Every distribution installs one subpackage of the shared `hkdfguard` namespace package.

```
pip install hkdfguard-securefile
```

```python
from hkdfguard.securefile import FileTooLargeError, KeyFileTrust, TrustedFile
```

`TrustedFile` reads a file only after its location passes the same symbolic-link, ownership and
permission checks the native library makes for a key file, with the principals `KeyFileTrust` adds
to the operating system's administrators - but none of a key file's rules about its contents, for
secret files, certificates and anything else that must not have been planted. It runs on Windows,
Linux and Apple silicon Macs, with no native HkdfGuard library installed: the checks are system calls
made through `ctypes` (Windows) and `os.lstat` (Linux and macOS), plus each path's ACL, which the
mode bits don't show - on macOS its extended ACL (`acl_get_link_np`), on Linux its POSIX access ACL
(`system.posix_acl_access`): an entry letting anyone but root, a trusted user or a trusted group
write to the file or a folder above it is refused, as group write would be. On Linux and macOS the
opened file must then be the one checked - the same device, inode, owner and mode - and on Windows
the folders are checked before the file is opened, and a UNC, device or network path is refused
before anything looks it up. HkdfGuard for Python never reads a key file itself; the native library does.

Keep these files on a local filesystem. On NFS, SMB, a virtual machine's shared folder or FUSE the owner
and mode come from another machine or a user-space process, and NFSv4 ACLs aren't read, so on Linux
and macOS a file there is refused with `PermissionError`. FUSE is accepted when root or a trusted user
mounted it. On macOS, so is a volume; one that ignores ownership is refused. Docker Desktop's bind
mounts, which show every file as root's, are accepted for development. (Windows refuses anything but a
local fixed drive.) `TrustedFile` checks who can write a file, not who can read it.

The caller bounds its size: `TrustedFile.read(path, trust, max_bytes)` reads at most one byte past
`max_bytes`, refusing a longer file with `FileTooLargeError` (an `OSError`), and returns the
contents, which may be empty, in a bytearray. `TrustedFile.read_with(path, trust, max_bytes, parse)`
hands a read-only view of the contents to `parse` and zeroes the buffer once it returns or raises,
for contents that are themselves secret. A missing file raises `FileNotFoundError`, and an untrusted
location `PermissionError`. On Linux and macOS, `TrustedFile.require_root_controlled(path,
directory=..., what=...)` makes the same walk with no one trusted but root, for a file or directory
something else will load code or configuration from, without reading it; a path that doesn't exist
passes when only root could create it.

Requires Python 3.12 or later. See the
[repository README](https://github.com/runsecure/hkdfguard-python#readme) for the full package list,
an example, configuration, the differences from the .NET library, and the security notes.

Licensed under the Mozilla Public License 2.0.
