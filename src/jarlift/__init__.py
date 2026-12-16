"""Read one domain's cookies from a local browser profile, in memory."""

from __future__ import annotations

from collections.abc import Iterable
from os import PathLike
from typing import Literal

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
from ._jar import Cookie, Jar
from ._netscape import netscape_file, read_file

Browser = Literal["brave", "chrome", "chromium", "edge", "opera", "vivaldi", "whale", "firefox", "safari"]


def read(
    browser: Browser,
    *,
    domain: str,
    names: Iterable[str] | None = None,
    profile: str | PathLike[str] | None = None,
) -> Jar:
    raise NotImplementedError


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
