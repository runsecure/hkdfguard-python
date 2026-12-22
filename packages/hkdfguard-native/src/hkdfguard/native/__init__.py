"""The native HkdfGuard runtime: :class:`NativeCryptoProviderFactory`, which opens key files and
native ephemeral keys in the native library's protected memory, and :class:`NativeCryptoProvider`,
the key it opens. The ctypes layer underneath is ``hkdfguard.native.interop``, from the
``hkdfguard-native-interop`` distribution."""

from pkgutil import extend_path

# hkdfguard-native-interop installs hkdfguard.native.interop. Installed wheels share one directory,
# but editable installs keep each distribution's src separate, so every one of them is searched.
__path__ = extend_path(__path__, __name__)

from hkdfguard.native._factory import NativeCryptoProviderFactory
from hkdfguard.native._provider import NativeCryptoProvider

__all__ = ["NativeCryptoProvider", "NativeCryptoProviderFactory"]
