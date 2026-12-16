"""Read one domain's cookies from a local browser profile, in memory."""

from __future__ import annotations

from collections.abc import Iterable
from os import PathLike
from typing import Literal

from ._browsers import check_platform, read_store
from ._errors import (
    AmbiguousCookie,
    AmbiguousProfile,
    FullDiskAccessDenied,
    JarliftError,
    KeyringDenied,
    NoStore,
    PermissionDenied,
    StoreBusy,
    StoreUnreadable,
    Undecryptable,
    UnsafePath,
    Unsupported,
)
from ._jar import Cookie, Jar, select
from ._netscape import netscape_file, read_file

Browser = Literal["brave", "chrome", "chromium", "edge", "opera", "vivaldi", "whale", "firefox", "safari"]


def read(
    browser: Browser,
    *,
    domain: str,
    names: Iterable[str] | None = None,
    profile: str | PathLike[str] | None = None,
) -> Jar:
    """Read `domain`'s cookies, and its subdomains', from one local browser profile, in memory.

    `names` keeps only those cookie names. `profile` is a profile name, or a path to a profile
    directory (Safari: to `Cookies.binarycookies`); None means the browser's default profile.
    Raise rather than return a partial jar: when a selected cookie cannot be decrypted, this
    raises `Undecryptable`. Nothing is written except a private snapshot, removed before return.
    """
    check_platform(browser)
    jar_domain, picks = select(domain, names)
    cookies, store = read_store(browser, profile, jar_domain, picks)
    try:
        return Jar(cookies, domain=jar_domain, browser=browser, store=store)
    except ValueError as error:
        raise StoreUnreadable(str(error)) from None


__all__ = [
    "AmbiguousCookie",
    "AmbiguousProfile",
    "Browser",
    "Cookie",
    "FullDiskAccessDenied",
    "Jar",
    "JarliftError",
    "KeyringDenied",
    "NoStore",
    "PermissionDenied",
    "StoreBusy",
    "StoreUnreadable",
    "Undecryptable",
    "UnsafePath",
    "Unsupported",
    "netscape_file",
    "read",
    "read_file",
]
