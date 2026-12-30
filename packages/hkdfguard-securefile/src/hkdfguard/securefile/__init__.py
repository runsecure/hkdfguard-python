"""Reads a secrets file, a certificate, or any other file that must not have been planted, only from
where no untrusted account could have written or replaced it - the native library's location checks,
made in Python. :class:`TrustedFile` reads a file, of a size the caller bounds;
:class:`KeyFileTrust` says who, besides the operating system's administrators, may have written it.
:func:`verify_private_folder` checks a folder about to be written into, and
:func:`verify_private_parent` where one is about to be made."""

from hkdfguard.securefile._private_folder import verify_private_folder, verify_private_parent
from hkdfguard.securefile._trust import KeyFileTrust
from hkdfguard.securefile._trusted_file import FileTooLargeError, TrustedFile

__all__ = ["FileTooLargeError", "KeyFileTrust", "TrustedFile", "verify_private_folder", "verify_private_parent"]
