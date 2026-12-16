"""Typed errors. Their text names cookies, domains, browsers and paths, never a cookie value."""

from __future__ import annotations

from typing import ClassVar


class JarliftError(Exception):
    """Base class. `kind` is a stable short string for logs and run records."""

    kind: ClassVar[str] = "error"


class Unsupported(JarliftError):
    """The platform or the browser is not supported (Windows, an unknown browser, Safari off macOS)."""

    kind = "unsupported"


class NoStore(JarliftError):
    """The profile, or its cookie database, does not exist."""

    kind = "no-store"


class AmbiguousProfile(JarliftError):
    """More than one profile holds a cookie database, and no `profile` was given."""

    kind = "ambiguous-profile"


class PermissionDenied(JarliftError):
    """The operating system refused to let this process read the cookie store."""

    kind = "permission-denied"


class FullDiskAccessDenied(PermissionDenied):
    """macOS refused to let this process read Safari's cookies. Grant it Full Disk Access."""

    kind = "fda-denied"


class UnsafePath(JarliftError):
    """The store is a symlink, leaves the profile directory, is not a regular file, belongs to another
    user, or is readable by others."""

    kind = "unsafe-path"


class KeyringDenied(JarliftError):
    """No key came from the OS keyring (macOS Keychain, Secret Service or KWallet) for encrypted cookies."""

    kind = "keyring-denied"


class Undecryptable(JarliftError):
    """A selected cookie could not be decrypted, so no jar is returned. `names` lists those cookies."""

    kind = "undecryptable"

    def __init__(self, message: str, names: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.names = names


class StoreBusy(JarliftError):
    """The store kept changing while it was copied. Try again later."""

    kind = "store-busy"


class StoreUnreadable(JarliftError):
    """The store is not a cookie database this version of jarlift can read."""

    kind = "store-unreadable"


class AmbiguousCookie(JarliftError):
    """`jar[name]` matched cookies with the same name on different domains or paths. Use `Jar.cookies()`."""

    kind = "ambiguous-cookie"
